#include "NASHelperNGAP.hpp"
#include "NASHelperS1AP.hpp"

#include <algorithm>
#include <chrono>
#include <cctype>
#include <cstring>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <limits>
#include <sstream>
#include <streambuf>
#include <string>
#include <vector>

namespace {

std::string trimAsciiWhitespace(std::string s) {
    while (!s.empty() && std::isspace(static_cast<unsigned char>(s.front()))) {
        s.erase(s.begin());
    }
    while (!s.empty() && std::isspace(static_cast<unsigned char>(s.back()))) {
        s.pop_back();
    }
    return s;
}

int hexNibble(char c) {
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f') {
        return 10 + (c - 'a');
    }
    if (c >= 'A' && c <= 'F') {
        return 10 + (c - 'A');
    }
    return -1;
}

bool decodeHexLine(const std::string& line, std::vector<std::uint8_t>& out, std::string& error) {
    out.clear();
    const std::string t = trimAsciiWhitespace(line);
    if (t.empty()) {
        return true;
    }
    if ((t.size() % 2U) != 0U) {
        error = "odd number of hex digits";
        return false;
    }
    out.reserve(t.size() / 2U);
    for (std::size_t i = 0; i < t.size(); i += 2U) {
        const int hi = hexNibble(t[i]);
        const int lo = hexNibble(t[i + 1]);
        if (hi < 0 || lo < 0) {
            error = "non-hex character";
            return false;
        }
        out.push_back(static_cast<std::uint8_t>((hi << 4) | lo));
    }
    return true;
}

const char* epdLabel(std::uint8_t epd) {
    if (epd == NASHelperNGAP::kExtendedProtocolDiscriminator5gsMobilityManagement) {
        return "5GMM";
    }
    if (epd == NASHelperNGAP::kExtendedProtocolDiscriminator5gsSessionManagement) {
        return "5GSM";
    }
    return "other EPD";
}

const char* pdLabelS1ap(std::uint8_t pd) {
    if (pd == NASHelperS1AP::kProtocolDiscriminatorEpsMobilityManagement) {
        return "EMM";
    }
    if (pd == NASHelperS1AP::kProtocolDiscriminatorEpsSessionManagement) {
        return "ESM";
    }
    return "other PD";
}

enum class NasWireStack { Ngap, S1ap };

void printHexPrefix(std::ostream& os, const std::uint8_t* p, std::size_t n, std::size_t maxShow = 16) {
    const std::size_t m = std::min(n, maxShow);
    os << std::hex << std::setfill('0');
    for (std::size_t i = 0; i < m; ++i) {
        os << std::setw(2) << static_cast<unsigned>(p[i]);
    }
    os << std::dec;
    if (n > m) {
        os << "…";
    }
}

void printHexFull(std::ostream& os, const std::uint8_t* p, std::size_t n) {
    os << std::hex << std::setfill('0');
    for (std::size_t i = 0; i < n; ++i) {
        os << std::setw(2) << static_cast<unsigned>(p[i]);
    }
    os << std::dec << std::setfill(' ');
}

void printNestedNasMessageContainerIfIei71(std::ostream& os,
                                           std::uint8_t iei,
                                           const std::vector<std::uint8_t>& value,
                                           const char* indent);

void printMobileIdentifierFooterIfAny(std::ostream& os, const NASHelperNGAP::PlainNasPrefix& plain, const char* indent) {
    const std::vector<std::string> labels = NASHelperNGAP::collectMobileIdentifierLabels(plain);
    if (labels.empty()) {
        return;
    }
    os << indent << "** ";
    for (std::size_t i = 0; i < labels.size(); ++i) {
        if (i > 0U) {
            os << ", ";
        }
        os << labels[i];
    }
    os << '\n';
}

void printRegistrationRequestBody(std::ostream& os,
                                  const NASHelperNGAP::PlainNasPrefix& plain,
                                  const char* indent) {
    NASHelperNGAP::RegistrationRequestInformationElementsParse reg{};
    if (!NASHelperNGAP::tryParseRegistrationRequestInformationElements(plain.information_elements,
                                                                     plain.information_element_octet_count, reg)) {
        os << indent << "registration_request_body: parse failed (too short for mandatory LV-E mobile identity)\n";
        return;
    }
    const auto& m = reg.mandatory;
    os << indent << "registration_request_body:\n";
    os << indent << "  5GS_registration_type+ngKSI_octet=0x" << std::hex << std::setw(2) << std::setfill('0')
       << static_cast<unsigned>(m.registration_type_and_ngksi_octet) << std::dec << " (5GS reg type bits 1-3=0x"
       << std::hex
       << static_cast<unsigned>(
              NASHelperNGAP::fiveGsRegistrationTypeFromRegistrationRequestOctet(m.registration_type_and_ngksi_octet))
       << ", ngKSI bits 5-7=0x"
       << static_cast<unsigned>(
              NASHelperNGAP::ngKsiFromRegistrationRequestOctet(m.registration_type_and_ngksi_octet))
       << std::dec << ")\n";
    os << indent << "  5GS_mobile_identity LV-E value length=" << m.five_gs_mobile_identity_value_octet_count
       << " preview ";
    printHexPrefix(os, m.five_gs_mobile_identity_value, m.five_gs_mobile_identity_value_octet_count, 24);
    os << '\n';
    if (!reg.optionals.empty()) {
        os << indent << "  optional_IEs (" << reg.optionals.size() << "):\n";
        for (std::size_t i = 0; i < reg.optionals.size(); ++i) {
            const auto& o = reg.optionals[i];
            os << indent << "    [" << i << "] ";
            switch (o.encoding) {
                case NASHelperNGAP::RegistrationRequestOptionalInformationElement::Encoding::Tv1:
                    os << "TV1 octet=0x" << std::hex << std::setw(2) << std::setfill('0')
                       << static_cast<unsigned>(o.tv1_octet) << std::dec << " (IEI high nibble 0x" << std::hex
                       << static_cast<unsigned>(o.iei) << std::dec << ")\n";
                    break;
                case NASHelperNGAP::RegistrationRequestOptionalInformationElement::Encoding::Tlv:
                    os << "TLV IEI=0x" << std::hex << std::setw(2) << std::setfill('0')
                       << static_cast<unsigned>(o.iei) << std::dec << " value_len=" << o.value.size() << " value ";
                    printHexPrefix(os, o.value.data(), o.value.size(), 16);
                    os << '\n';
                    break;
                case NASHelperNGAP::RegistrationRequestOptionalInformationElement::Encoding::TlvE:
                    os << "TLV-E IEI=0x" << std::hex << std::setw(2) << std::setfill('0')
                       << static_cast<unsigned>(o.iei) << std::dec << " value_len=" << o.value.size() << " value ";
                    printHexPrefix(os, o.value.data(), o.value.size(), 16);
                    os << '\n';
                    printNestedNasMessageContainerIfIei71(os, o.iei, o.value, indent);
                    break;
            }
        }
    }
    if (reg.unparsed_octet_count > 0U && reg.unparsed_begin != nullptr) {
        os << indent << "  unparsed_tail_octets=" << reg.unparsed_octet_count << " ";
        printHexPrefix(os, reg.unparsed_begin, reg.unparsed_octet_count, 24);
        os << '\n';
    }
}

void printRegistrationAcceptBody(std::ostream& os,
                                 const NASHelperNGAP::PlainNasPrefix& plain,
                                 const char* indent) {
    NASHelperNGAP::RegistrationAcceptInformationElementsParse acc{};
    if (!NASHelperNGAP::tryParseRegistrationAcceptInformationElements(plain.information_elements,
                                                                      plain.information_element_octet_count, acc)) {
        os << indent << "registration_accept_body: parse failed (too short for mandatory LV 5GS registration result)\n";
        return;
    }
    const auto& m = acc.mandatory;
    os << indent << "registration_accept_body:\n";
    os << indent << "  5GS_registration_result LV length_octet=0x" << std::hex << std::setw(2) << std::setfill('0')
       << static_cast<unsigned>(m.five_gs_registration_result_length_octet) << std::dec
       << " value_len=" << m.five_gs_registration_result_value_octet_count << " value ";
    printHexPrefix(os, m.five_gs_registration_result_value, m.five_gs_registration_result_value_octet_count, 24);
    os << '\n';
    if (!acc.optionals.empty()) {
        os << indent << "  optional_IEs (" << acc.optionals.size() << "):\n";
        for (std::size_t i = 0; i < acc.optionals.size(); ++i) {
            const auto& o = acc.optionals[i];
            os << indent << "    [" << i << "] ";
            switch (o.encoding) {
                case NASHelperNGAP::RegistrationAcceptOptionalInformationElement::Encoding::Tv1:
                    os << "TV1 octet=0x" << std::hex << std::setw(2) << std::setfill('0')
                       << static_cast<unsigned>(o.tv1_octet) << std::dec << " (IEI high nibble 0x" << std::hex
                       << static_cast<unsigned>(o.iei) << std::dec << ")\n";
                    break;
                case NASHelperNGAP::RegistrationAcceptOptionalInformationElement::Encoding::Tlv:
                    os << "TLV IEI=0x" << std::hex << std::setw(2) << std::setfill('0')
                       << static_cast<unsigned>(o.iei) << std::dec << " value_len=" << o.value.size() << " value ";
                    printHexPrefix(os, o.value.data(), o.value.size(), 16);
                    os << '\n';
                    break;
                case NASHelperNGAP::RegistrationAcceptOptionalInformationElement::Encoding::TlvE:
                    os << "TLV-E IEI=0x" << std::hex << std::setw(2) << std::setfill('0')
                       << static_cast<unsigned>(o.iei) << std::dec << " value_len=" << o.value.size() << " value ";
                    printHexPrefix(os, o.value.data(), o.value.size(), 16);
                    os << '\n';
                    printNestedNasMessageContainerIfIei71(os, o.iei, o.value, indent);
                    break;
            }
        }
    }
    if (acc.unparsed_octet_count > 0U && acc.unparsed_begin != nullptr) {
        os << indent << "  unparsed_tail_octets=" << acc.unparsed_octet_count << " ";
        printHexPrefix(os, acc.unparsed_begin, acc.unparsed_octet_count, 24);
        os << '\n';
    }
}

void printUlNasTransportBody(std::ostream& os, const NASHelperNGAP::PlainNasPrefix& plain, const char* indent) {
    NASHelperNGAP::UlNasTransportInformationElementsParse ul{};
    if (!NASHelperNGAP::tryParseUlNasTransportInformationElements(plain.information_elements,
                                                                 plain.information_element_octet_count, ul)) {
        os << indent << "ul_nas_transport_body: parse failed (too short for mandatory LV-E payload container)\n";
        return;
    }
    const auto& m = ul.mandatory;
    os << indent << "ul_nas_transport_body:\n";
    os << indent << "  payload_container_type+spare_octet=0x" << std::hex << std::setw(2) << std::setfill('0')
       << static_cast<unsigned>(m.payload_container_type_and_spare_octet) << std::dec
       << " (payload_container_type half-octet bits1-4=0x" << std::hex
       << static_cast<unsigned>(
              NASHelperNGAP::ulNasTransportPayloadContainerTypeHalfOctet(m.payload_container_type_and_spare_octet))
       << ", spare bits5-8=0x"
       << static_cast<unsigned>(
              NASHelperNGAP::ulNasTransportSpareHalfOctetHighNibble(m.payload_container_type_and_spare_octet))
       << std::dec << ")\n";
    os << indent << "  payload_container LV-E value_len=" << m.payload_container_value_octet_count << " preview ";
    printHexPrefix(os, m.payload_container_value, m.payload_container_value_octet_count, 24);
    os << '\n';
    if (!ul.optionals.empty()) {
        os << indent << "  optional_IEs (" << ul.optionals.size() << "):\n";
        for (std::size_t i = 0; i < ul.optionals.size(); ++i) {
            const auto& o = ul.optionals[i];
            os << indent << "    [" << i << "] ";
            switch (o.encoding) {
                case NASHelperNGAP::UlNasTransportOptionalInformationElement::Encoding::Tv1:
                    os << "TV1 octet=0x" << std::hex << std::setw(2) << std::setfill('0')
                       << static_cast<unsigned>(o.tv1_octet) << std::dec << " (IEI high nibble 0x" << std::hex
                       << static_cast<unsigned>(o.iei) << std::dec << ")\n";
                    break;
                case NASHelperNGAP::UlNasTransportOptionalInformationElement::Encoding::Tv2:
                    os << "TV IEI=0x" << std::hex << std::setw(2) << std::setfill('0')
                       << static_cast<unsigned>(o.iei) << std::dec << " value_octet=0x" << std::hex
                       << std::setw(2) << static_cast<unsigned>(o.tv2_value_octet) << std::dec << '\n';
                    break;
                case NASHelperNGAP::UlNasTransportOptionalInformationElement::Encoding::Tlv:
                    os << "TLV IEI=0x" << std::hex << std::setw(2) << std::setfill('0')
                       << static_cast<unsigned>(o.iei) << std::dec << " value_len=" << o.value.size() << " value ";
                    printHexPrefix(os, o.value.data(), o.value.size(), 16);
                    os << '\n';
                    break;
            }
        }
    }
    if (ul.unparsed_octet_count > 0U && ul.unparsed_begin != nullptr) {
        os << indent << "  unparsed_tail_octets=" << ul.unparsed_octet_count << " ";
        printHexPrefix(os, ul.unparsed_begin, ul.unparsed_octet_count, 24);
        os << '\n';
    }
}

void printDlNasTransportBody(std::ostream& os, const NASHelperNGAP::PlainNasPrefix& plain, const char* indent) {
    NASHelperNGAP::DlNasTransportInformationElementsParse dl{};
    if (!NASHelperNGAP::tryParseDlNasTransportInformationElements(plain.information_elements,
                                                                 plain.information_element_octet_count, dl)) {
        os << indent << "dl_nas_transport_body: parse failed (too short for mandatory LV-E payload container)\n";
        return;
    }
    const auto& m = dl.mandatory;
    os << indent << "dl_nas_transport_body:\n";
    os << indent << "  payload_container_type+spare_octet=0x" << std::hex << std::setw(2) << std::setfill('0')
       << static_cast<unsigned>(m.payload_container_type_and_spare_octet) << std::dec
       << " (payload_container_type half-octet bits1-4=0x" << std::hex
       << static_cast<unsigned>(
              NASHelperNGAP::dlNasTransportPayloadContainerTypeHalfOctet(m.payload_container_type_and_spare_octet))
       << ", spare bits5-8=0x"
       << static_cast<unsigned>(
              NASHelperNGAP::dlNasTransportSpareHalfOctetHighNibble(m.payload_container_type_and_spare_octet))
       << std::dec << ")\n";
    os << indent << "  payload_container LV-E value_len=" << m.payload_container_value_octet_count << " preview ";
    printHexPrefix(os, m.payload_container_value, m.payload_container_value_octet_count, 24);
    os << '\n';
    if (!dl.optionals.empty()) {
        os << indent << "  optional_IEs (" << dl.optionals.size() << "):\n";
        for (std::size_t i = 0; i < dl.optionals.size(); ++i) {
            const auto& o = dl.optionals[i];
            os << indent << "    [" << i << "] ";
            switch (o.encoding) {
                case NASHelperNGAP::DlNasTransportOptionalInformationElement::Encoding::Tv2:
                    os << "TV IEI=0x" << std::hex << std::setw(2) << std::setfill('0')
                       << static_cast<unsigned>(o.iei) << std::dec << " value_octet=0x" << std::hex
                       << std::setw(2) << static_cast<unsigned>(o.tv2_value_octet) << std::dec << '\n';
                    break;
                case NASHelperNGAP::DlNasTransportOptionalInformationElement::Encoding::Tlv:
                    os << "TLV IEI=0x" << std::hex << std::setw(2) << std::setfill('0')
                       << static_cast<unsigned>(o.iei) << std::dec << " value_len=" << o.value.size() << " value ";
                    printHexPrefix(os, o.value.data(), o.value.size(), 16);
                    os << '\n';
                    break;
            }
        }
    }
    if (dl.unparsed_octet_count > 0U && dl.unparsed_begin != nullptr) {
        os << indent << "  unparsed_tail_octets=" << dl.unparsed_octet_count << " ";
        printHexPrefix(os, dl.unparsed_begin, dl.unparsed_octet_count, 24);
        os << '\n';
    }
}

void printDeregistrationRequestUeOriginatingBody(std::ostream& os,
                                                 const NASHelperNGAP::PlainNasPrefix& plain,
                                                 const char* indent) {
    NASHelperNGAP::DeregistrationRequestUeOriginatingInformationElementsParse dereg{};
    if (!NASHelperNGAP::tryParseDeregistrationRequestUeOriginatingInformationElements(
            plain.information_elements, plain.information_element_octet_count, dereg)) {
        os << indent
           << "deregistration_request_ue_originating_body: parse failed (too short for mandatory LV-E mobile "
              "identity)\n";
        return;
    }
    const auto& m = dereg.mandatory;
    os << indent << "deregistration_request_ue_originating_body:\n";
    os << indent << "  de-registration_type+ngKSI_octet=0x" << std::hex << std::setw(2) << std::setfill('0')
       << static_cast<unsigned>(m.deregistration_type_and_ngksi_octet) << std::dec
       << " (de-registration type bits1-3=0x" << std::hex
       << static_cast<unsigned>(
              NASHelperNGAP::deregistrationTypeFromDeregistrationRequestOctet(m.deregistration_type_and_ngksi_octet))
       << ", ngKSI bits5-7=0x"
       << static_cast<unsigned>(
              NASHelperNGAP::ngKsiFromDeregistrationRequestOctet(m.deregistration_type_and_ngksi_octet))
       << std::dec << ")\n";
    os << indent << "  5GS_mobile_identity LV-E value length=" << m.five_gs_mobile_identity_value_octet_count
       << " preview ";
    printHexPrefix(os, m.five_gs_mobile_identity_value, m.five_gs_mobile_identity_value_octet_count, 24);
    os << '\n';
    if (!dereg.optionals.empty()) {
        os << indent << "  optional_IEs (" << dereg.optionals.size() << "):\n";
        for (std::size_t i = 0; i < dereg.optionals.size(); ++i) {
            const auto& o = dereg.optionals[i];
            os << indent << "    [" << i << "] ";
            switch (o.encoding) {
                case NASHelperNGAP::DeregistrationRequestUeOriginatingOptionalInformationElement::Encoding::Tlv:
                    os << "TLV IEI=0x" << std::hex << std::setw(2) << std::setfill('0')
                       << static_cast<unsigned>(o.iei) << std::dec << " value_len=" << o.value.size() << " value ";
                    printHexPrefix(os, o.value.data(), o.value.size(), 16);
                    os << '\n';
                    break;
                case NASHelperNGAP::DeregistrationRequestUeOriginatingOptionalInformationElement::Encoding::TlvE:
                    os << "TLV-E IEI=0x" << std::hex << std::setw(2) << std::setfill('0')
                       << static_cast<unsigned>(o.iei) << std::dec << " value_len=" << o.value.size() << " value ";
                    printHexPrefix(os, o.value.data(), o.value.size(), 16);
                    os << '\n';
                    printNestedNasMessageContainerIfIei71(os, o.iei, o.value, indent);
                    break;
            }
        }
    }
    if (dereg.unparsed_octet_count > 0U && dereg.unparsed_begin != nullptr) {
        os << indent << "  unparsed_tail_octets=" << dereg.unparsed_octet_count << " ";
        printHexPrefix(os, dereg.unparsed_begin, dereg.unparsed_octet_count, 24);
        os << '\n';
    }
}

void printServiceRequestBody(std::ostream& os, const NASHelperNGAP::PlainNasPrefix& plain, const char* indent) {
    NASHelperNGAP::ServiceRequestInformationElementsParse sr{};
    if (!NASHelperNGAP::tryParseServiceRequestInformationElements(plain.information_elements,
                                                                  plain.information_element_octet_count, sr)) {
        os << indent << "service_request_body: parse failed (too short for mandatory LV-E 5G-S-TMSI)\n";
        return;
    }
    const auto& m = sr.mandatory;
    os << indent << "service_request_body:\n";
    os << indent << "  ngKSI+service_type_octet=0x" << std::hex << std::setw(2) << std::setfill('0')
       << static_cast<unsigned>(m.ngksi_and_service_type_octet) << std::dec << " (ngKSI bits5-7=0x" << std::hex
       << static_cast<unsigned>(
              NASHelperNGAP::ngKsiFromServiceRequestOctet(m.ngksi_and_service_type_octet))
       << ", service_type bits1-4=0x"
       << static_cast<unsigned>(
              NASHelperNGAP::serviceTypeFromServiceRequestOctet(m.ngksi_and_service_type_octet))
       << std::dec << ")\n";
    os << indent << "  5G-S-TMSI LV-E value_len=" << m.five_g_s_tmsi_value_octet_count << " preview ";
    printHexPrefix(os, m.five_g_s_tmsi_value, m.five_g_s_tmsi_value_octet_count, 24);
    os << '\n';
    if (!sr.optionals.empty()) {
        os << indent << "  optional_IEs (" << sr.optionals.size() << "):\n";
        for (std::size_t i = 0; i < sr.optionals.size(); ++i) {
            const auto& o = sr.optionals[i];
            os << indent << "    [" << i << "] ";
            switch (o.encoding) {
                case NASHelperNGAP::ServiceRequestOptionalInformationElement::Encoding::Tlv:
                    os << "TLV IEI=0x" << std::hex << std::setw(2) << std::setfill('0')
                       << static_cast<unsigned>(o.iei) << std::dec << " value_len=" << o.value.size() << " value ";
                    printHexPrefix(os, o.value.data(), o.value.size(), 16);
                    os << '\n';
                    break;
                case NASHelperNGAP::ServiceRequestOptionalInformationElement::Encoding::TlvE:
                    os << "TLV-E IEI=0x" << std::hex << std::setw(2) << std::setfill('0')
                       << static_cast<unsigned>(o.iei) << std::dec << " value_len=" << o.value.size() << " value ";
                    printHexPrefix(os, o.value.data(), o.value.size(), 16);
                    os << '\n';
                    printNestedNasMessageContainerIfIei71(os, o.iei, o.value, indent);
                    break;
            }
        }
    }
    if (sr.unparsed_octet_count > 0U && sr.unparsed_begin != nullptr) {
        os << indent << "  unparsed_tail_octets=" << sr.unparsed_octet_count << " ";
        printHexPrefix(os, sr.unparsed_begin, sr.unparsed_octet_count, 24);
        os << '\n';
    }
}

void printServiceAcceptBody(std::ostream& os, const NASHelperNGAP::PlainNasPrefix& plain, const char* indent) {
    NASHelperNGAP::ServiceAcceptInformationElementsParse sa{};
    if (!NASHelperNGAP::tryParseServiceAcceptInformationElements(plain.information_elements,
                                                                plain.information_element_octet_count, sa)) {
        os << indent << "service_accept_body: parse failed (invalid information element pointer)\n";
        return;
    }
    os << indent << "service_accept_body (no mandatory IEs after message type):\n";
    if (!sa.optionals.empty()) {
        os << indent << "  optional_IEs (" << sa.optionals.size() << "):\n";
        for (std::size_t i = 0; i < sa.optionals.size(); ++i) {
            const auto& o = sa.optionals[i];
            os << indent << "    [" << i << "] ";
            switch (o.encoding) {
                case NASHelperNGAP::ServiceAcceptOptionalInformationElement::Encoding::Tlv:
                    os << "TLV IEI=0x" << std::hex << std::setw(2) << std::setfill('0')
                       << static_cast<unsigned>(o.iei) << std::dec << " value_len=" << o.value.size() << " value ";
                    printHexPrefix(os, o.value.data(), o.value.size(), 16);
                    os << '\n';
                    break;
                case NASHelperNGAP::ServiceAcceptOptionalInformationElement::Encoding::TlvE:
                    os << "TLV-E IEI=0x" << std::hex << std::setw(2) << std::setfill('0')
                       << static_cast<unsigned>(o.iei) << std::dec << " value_len=" << o.value.size() << " value ";
                    printHexPrefix(os, o.value.data(), o.value.size(), 16);
                    os << '\n';
                    printNestedNasMessageContainerIfIei71(os, o.iei, o.value, indent);
                    break;
            }
        }
    } else {
        os << indent << "  optional_IEs: none\n";
    }
    if (sa.unparsed_octet_count > 0U && sa.unparsed_begin != nullptr) {
        os << indent << "  unparsed_tail_octets=" << sa.unparsed_octet_count << " ";
        printHexPrefix(os, sa.unparsed_begin, sa.unparsed_octet_count, 24);
        os << '\n';
    }
}

void printIdentityRequestBody(std::ostream& os, const NASHelperNGAP::PlainNasPrefix& plain, const char* indent) {
    NASHelperNGAP::IdentityRequestInformationElementsParse id{};
    if (!NASHelperNGAP::tryParseIdentityRequestInformationElements(plain.information_elements,
                                                                  plain.information_element_octet_count, id)) {
        os << indent << "identity_request_body: parse failed (missing mandatory identity_type+spare octet)\n";
        return;
    }
    os << indent << "identity_request_body:\n";
    os << indent << "  identity_type+spare_octet=0x" << std::hex << std::setw(2) << std::setfill('0')
       << static_cast<unsigned>(id.identity_type_and_spare_octet) << std::dec
       << " (5GS_identity_type bits1-4=0x" << std::hex
       << static_cast<unsigned>(
              NASHelperNGAP::identityTypeFromIdentityRequestOctet(id.identity_type_and_spare_octet))
       << ", spare bits5-8=0x"
       << static_cast<unsigned>(
              NASHelperNGAP::identityRequestSpareHalfOctetHighNibble(id.identity_type_and_spare_octet))
       << std::dec << ")\n";
    if (id.unparsed_octet_count > 0U && id.unparsed_begin != nullptr) {
        os << indent << "  unparsed_tail_octets=" << id.unparsed_octet_count << " ";
        printHexPrefix(os, id.unparsed_begin, id.unparsed_octet_count, 24);
        os << '\n';
    }
}

void printIdentityResponseBody(std::ostream& os, const NASHelperNGAP::PlainNasPrefix& plain, const char* indent) {
    NASHelperNGAP::IdentityResponseInformationElementsParse idr{};
    if (!NASHelperNGAP::tryParseIdentityResponseInformationElements(plain.information_elements,
                                                                  plain.information_element_octet_count, idr)) {
        os << indent << "identity_response_body: parse failed (too short for mandatory LV-E mobile identity)\n";
        return;
    }
    os << indent << "identity_response_body:\n";
    os << indent << "  mobile_identity LV-E value_len=" << idr.mobile_identity_value_octet_count << " preview ";
    printHexPrefix(os, idr.mobile_identity_value, idr.mobile_identity_value_octet_count, 24);
    os << '\n';
    if (idr.unparsed_octet_count > 0U && idr.unparsed_begin != nullptr) {
        os << indent << "  unparsed_tail_octets=" << idr.unparsed_octet_count << " ";
        printHexPrefix(os, idr.unparsed_begin, idr.unparsed_octet_count, 24);
        os << '\n';
    }
}

void printAuthenticationRequestBody(std::ostream& os, const NASHelperNGAP::PlainNasPrefix& plain, const char* indent) {
    NASHelperNGAP::AuthenticationRequestInformationElementsParse ar{};
    if (!NASHelperNGAP::tryParseAuthenticationRequestInformationElements(plain.information_elements,
                                                                       plain.information_element_octet_count, ar)) {
        os << indent << "authentication_request_body: parse failed (too short for mandatory ngKSI+spare or ABBA LV)\n";
        return;
    }
    const auto& m = ar.mandatory;
    os << indent << "authentication_request_body:\n";
    os << indent << "  ngKSI+spare_octet=0x" << std::hex << std::setw(2) << std::setfill('0')
       << static_cast<unsigned>(m.ngksi_and_spare_octet) << std::dec << " (ngKSI bits5-7=0x" << std::hex
       << static_cast<unsigned>(
              NASHelperNGAP::ngKsiFromAuthenticationRequestOctet(m.ngksi_and_spare_octet))
       << ", spare bits1-4=0x"
       << static_cast<unsigned>(
              NASHelperNGAP::authenticationRequestSpareHalfOctetLowNibble(m.ngksi_and_spare_octet))
       << std::dec << ")\n";
    os << indent << "  ABBA LV value_len=" << m.abba_value_octet_count << " value ";
    printHexPrefix(os, m.abba_value, m.abba_value_octet_count, 24);
    os << '\n';
    if (!ar.optionals.empty()) {
        os << indent << "  optional_IEs (" << ar.optionals.size() << "):\n";
        for (std::size_t i = 0; i < ar.optionals.size(); ++i) {
            const auto& o = ar.optionals[i];
            os << indent << "    [" << i << "] ";
            switch (o.encoding) {
                case NASHelperNGAP::AuthenticationRequestOptionalInformationElement::Encoding::TvRand:
                    os << "TV IEI=0x21 RAND value_len=" << o.value.size() << " value ";
                    printHexPrefix(os, o.value.data(), o.value.size(), 24);
                    os << '\n';
                    break;
                case NASHelperNGAP::AuthenticationRequestOptionalInformationElement::Encoding::Tlv:
                    os << "TLV IEI=0x" << std::hex << std::setw(2) << std::setfill('0')
                       << static_cast<unsigned>(o.iei) << std::dec << " value_len=" << o.value.size() << " value ";
                    printHexPrefix(os, o.value.data(), o.value.size(), 16);
                    os << '\n';
                    break;
                case NASHelperNGAP::AuthenticationRequestOptionalInformationElement::Encoding::TlvE:
                    os << "TLV-E IEI=0x" << std::hex << std::setw(2) << std::setfill('0')
                       << static_cast<unsigned>(o.iei) << std::dec << " value_len=" << o.value.size() << " value ";
                    printHexPrefix(os, o.value.data(), o.value.size(), 16);
                    os << '\n';
                    printNestedNasMessageContainerIfIei71(os, o.iei, o.value, indent);
                    break;
            }
        }
    }
    if (ar.unparsed_octet_count > 0U && ar.unparsed_begin != nullptr) {
        os << indent << "  unparsed_tail_octets=" << ar.unparsed_octet_count << " ";
        printHexPrefix(os, ar.unparsed_begin, ar.unparsed_octet_count, 24);
        os << '\n';
    }
}

void printAuthenticationResponseBody(std::ostream& os, const NASHelperNGAP::PlainNasPrefix& plain, const char* indent) {
    NASHelperNGAP::AuthenticationResponseInformationElementsParse aresp{};
    if (!NASHelperNGAP::tryParseAuthenticationResponseInformationElements(plain.information_elements,
                                                                       plain.information_element_octet_count,
                                                                       aresp)) {
        os << indent << "authentication_response_body: parse failed (invalid information element pointer)\n";
        return;
    }
    os << indent << "authentication_response_body (optional IEs only):\n";
    if (!aresp.optionals.empty()) {
        os << indent << "  optional_IEs (" << aresp.optionals.size() << "):\n";
        for (std::size_t i = 0; i < aresp.optionals.size(); ++i) {
            const auto& o = aresp.optionals[i];
            os << indent << "    [" << i << "] ";
            switch (o.encoding) {
                case NASHelperNGAP::AuthenticationResponseOptionalInformationElement::Encoding::Tlv:
                    os << "TLV IEI=0x" << std::hex << std::setw(2) << std::setfill('0')
                       << static_cast<unsigned>(o.iei) << std::dec << " value_len=" << o.value.size() << " value ";
                    printHexPrefix(os, o.value.data(), o.value.size(), 24);
                    os << '\n';
                    break;
                case NASHelperNGAP::AuthenticationResponseOptionalInformationElement::Encoding::TlvE:
                    os << "TLV-E IEI=0x" << std::hex << std::setw(2) << std::setfill('0')
                       << static_cast<unsigned>(o.iei) << std::dec << " value_len=" << o.value.size() << " value ";
                    printHexPrefix(os, o.value.data(), o.value.size(), 16);
                    os << '\n';
                    printNestedNasMessageContainerIfIei71(os, o.iei, o.value, indent);
                    break;
            }
        }
    } else {
        os << indent << "  optional_IEs: none\n";
    }
    if (aresp.unparsed_octet_count > 0U && aresp.unparsed_begin != nullptr) {
        os << indent << "  unparsed_tail_octets=" << aresp.unparsed_octet_count << " ";
        printHexPrefix(os, aresp.unparsed_begin, aresp.unparsed_octet_count, 24);
        os << '\n';
    }
}

void printSecurityModeCommandBody(std::ostream& os, const NASHelperNGAP::PlainNasPrefix& plain, const char* indent) {
    NASHelperNGAP::SecurityModeCommandInformationElementsParse smc{};
    if (!NASHelperNGAP::tryParseSecurityModeCommandInformationElements(plain.information_elements,
                                                                       plain.information_element_octet_count, smc)) {
        os << indent << "security_mode_command_body: parse failed (too short for mandatory NAS algorithms, ngKSI+spare, "
              "or LV replayed UE security capabilities)\n";
        return;
    }
    const auto& m = smc.mandatory;
    os << indent << "security_mode_command_body:\n";
    os << indent << "  selected_NAS_security_algorithms=0x" << std::hex << std::setw(2) << std::setfill('0')
       << static_cast<unsigned>(m.selected_nas_security_algorithms_octet) << std::dec
       << " ciphering(upper nibble)=0x" << std::hex
       << static_cast<unsigned>(
              NASHelperNGAP::nasSecurityAlgorithmsCipheringNibble(m.selected_nas_security_algorithms_octet))
       << " integrity(lower nibble)=0x"
       << static_cast<unsigned>(
              NASHelperNGAP::nasSecurityAlgorithmsIntegrityNibble(m.selected_nas_security_algorithms_octet))
       << std::dec << '\n';
    os << indent << "  ngKSI+spare_octet=0x" << std::hex << std::setw(2) << std::setfill('0')
       << static_cast<unsigned>(m.ngksi_and_spare_octet) << std::dec << " (ngKSI bits5-7=0x" << std::hex
       << static_cast<unsigned>(NASHelperNGAP::ngKsiFromSecurityModeCommandOctet(m.ngksi_and_spare_octet))
       << ", spare bits1-4=0x"
       << static_cast<unsigned>(
              NASHelperNGAP::securityModeCommandSpareHalfOctetLowNibble(m.ngksi_and_spare_octet))
       << std::dec << ")\n";
    os << indent << "  replayed_UE_security_capabilities LV value_len=" << m.replayed_ue_security_capabilities_value_octet_count
       << " value ";
    printHexPrefix(os, m.replayed_ue_security_capabilities_value,
                   m.replayed_ue_security_capabilities_value_octet_count, 24);
    os << '\n';
    if (!smc.optionals.empty()) {
        os << indent << "  optional_IEs (" << smc.optionals.size() << "):\n";
        for (std::size_t i = 0; i < smc.optionals.size(); ++i) {
            const auto& o = smc.optionals[i];
            os << indent << "    [" << i << "] ";
            switch (o.encoding) {
                case NASHelperNGAP::SecurityModeCommandOptionalInformationElement::Encoding::Tv1:
                    os << "TV1 octet=0x" << std::hex << std::setw(2) << std::setfill('0')
                       << static_cast<unsigned>(o.tv1_octet) << std::dec << " (IEI high nibble 0x" << std::hex
                       << static_cast<unsigned>(o.iei) << std::dec << ")\n";
                    break;
                case NASHelperNGAP::SecurityModeCommandOptionalInformationElement::Encoding::Tv2:
                    os << "TV IEI=0x57 value_octet=0x" << std::hex << std::setw(2) << std::setfill('0')
                       << static_cast<unsigned>(o.tv2_value_octet) << std::dec << '\n';
                    break;
                case NASHelperNGAP::SecurityModeCommandOptionalInformationElement::Encoding::Tlv:
                    os << "TLV IEI=0x" << std::hex << std::setw(2) << std::setfill('0')
                       << static_cast<unsigned>(o.iei) << std::dec << " value_len=" << o.value.size() << " value ";
                    printHexPrefix(os, o.value.data(), o.value.size(), 16);
                    os << '\n';
                    break;
                case NASHelperNGAP::SecurityModeCommandOptionalInformationElement::Encoding::TlvE:
                    os << "TLV-E IEI=0x" << std::hex << std::setw(2) << std::setfill('0')
                       << static_cast<unsigned>(o.iei) << std::dec << " value_len=" << o.value.size() << " value ";
                    printHexPrefix(os, o.value.data(), o.value.size(), 16);
                    os << '\n';
                    printNestedNasMessageContainerIfIei71(os, o.iei, o.value, indent);
                    break;
            }
        }
    }
    if (smc.unparsed_octet_count > 0U && smc.unparsed_begin != nullptr) {
        os << indent << "  unparsed_tail_octets=" << smc.unparsed_octet_count << " ";
        printHexPrefix(os, smc.unparsed_begin, smc.unparsed_octet_count, 24);
        os << '\n';
    }
}

const char* securityModeCompleteTlvEInterpretation(std::uint8_t iei) {
    switch (iei) {
        case 0x77U:
            return "IMEISV";
        case NASHelperNGAP::kIeiNasMessageContainer:
            return "NAS message container";
        case 0x78U:
            return "non-IMEISV PEI";
        default:
            return nullptr;
    }
}

void printSecurityModeCompleteBody(std::ostream& os, const NASHelperNGAP::PlainNasPrefix& plain, const char* indent) {
    NASHelperNGAP::SecurityModeCompleteInformationElementsParse sm{};
    if (!NASHelperNGAP::tryParseSecurityModeCompleteInformationElements(plain.information_elements,
                                                                       plain.information_element_octet_count, sm)) {
        os << indent << "security_mode_complete_body: parse failed (invalid information element pointer)\n";
        return;
    }
    os << indent << "security_mode_complete_body (optional TLV-E IEs only):\n";
    if (!sm.optionals.empty()) {
        os << indent << "  optional_IEs (" << sm.optionals.size() << "):\n";
        for (std::size_t i = 0; i < sm.optionals.size(); ++i) {
            const auto& o = sm.optionals[i];
            os << indent << "    [" << i << "] TLV-E IEI=0x" << std::hex << std::setw(2) << std::setfill('0')
               << static_cast<unsigned>(o.iei) << std::dec;
            if (const char* smcName = securityModeCompleteTlvEInterpretation(o.iei)) {
                os << " (" << smcName << ')';
            }
            os << " value_len=" << o.value.size() << " value ";
            printHexPrefix(os, o.value.data(), o.value.size(), 16);
            os << '\n';
            printNestedNasMessageContainerIfIei71(os, o.iei, o.value, indent);
        }
    } else {
        os << indent << "  optional_IEs: none\n";
    }
    if (sm.unparsed_octet_count > 0U && sm.unparsed_begin != nullptr) {
        os << indent << "  unparsed_tail_octets=" << sm.unparsed_octet_count << " ";
        printHexPrefix(os, sm.unparsed_begin, sm.unparsed_octet_count, 24);
        os << '\n';
    }
}

void printSecurityProtectedNasEnvelopeBreakdown(std::ostream& os,
                                                const NASHelperNGAP::SecurityProtectedNasEnvelope& sec,
                                                const char* indent,
                                                bool nasMessageContainerEmptyContext) {
    if (nasMessageContainerEmptyContext) {
        os << indent
           << "preceding_message_not_from_stream(parser has no prior SMC; NAS message container IE)=none\n";
    } else if (sec.preceding_message_nas_security_algorithms_octet.has_value()) {
        const std::uint8_t p = *sec.preceding_message_nas_security_algorithms_octet;
        os << indent << "preceding_message(from prior SMC) nas_security_algorithms_octet=0x" << std::hex
           << std::setw(2) << std::setfill('0') << static_cast<unsigned>(p) << std::dec;
        if (sec.preceding_message_ciphering_indicator.has_value()) {
            os << " preceding_ciphering=";
            switch (*sec.preceding_message_ciphering_indicator) {
                case NasSecurityContextNullEncryptionIndicator::NullEncryptionActive:
                    os << "null encryption (NEA0)\n";
                    break;
                case NasSecurityContextNullEncryptionIndicator::Encrypted:
                    os << "non-null encryption\n";
                    break;
                default:
                    os << "other\n";
                    break;
            }
        } else {
            os << '\n';
        }
    } else {
        os << indent << "preceding_message(from prior SMC)=none yet\n";
    }
    os << indent << "EPD=0x" << std::hex << std::setw(2) << std::setfill('0')
       << static_cast<unsigned>(sec.extended_protocol_discriminator) << std::dec << '\n';
    os << indent << "octet1(security header)=0x" << std::hex << std::setw(2) << std::setfill('0')
       << static_cast<unsigned>(sec.octet1_security_header) << std::dec
       << " security_header_type(nibble)=0x" << std::hex
       << static_cast<unsigned>(sec.security_header_type) << std::dec << '\n';
    os << indent << "mac(4 octets)=";
    os << std::hex << std::setfill('0');
    for (std::size_t i = 0; i < sec.message_authentication_code.size(); ++i) {
        os << std::setw(2) << static_cast<unsigned>(sec.message_authentication_code[i]);
    }
    os << std::dec << '\n';
    os << indent << "sequence_number=0x" << std::hex << std::setw(2) << std::setfill('0')
       << static_cast<unsigned>(sec.sequence_number) << std::dec << '\n';
    os << indent << "inner_nas_octets=" << sec.inner_nas_octet_count << " preview ";
    printHexPrefix(os, sec.inner_nas_octets, sec.inner_nas_octet_count);
    os << '\n';
    if (sec.inner_nas_security_algorithms_octet.has_value()) {
        const std::uint8_t ialg = *sec.inner_nas_security_algorithms_octet;
        os << indent << "inner_nas_security_algorithms_octet(this PDU inner SMC)=0x" << std::hex << std::setw(2)
           << std::setfill('0') << static_cast<unsigned>(ialg) << std::dec << '\n';
    }
    if (sec.inner_ciphering_indicator.has_value()) {
        os << indent << "inner_ciphering(from SMC ciphering nibble)=";
        switch (*sec.inner_ciphering_indicator) {
            case NasSecurityContextNullEncryptionIndicator::NullEncryptionActive:
                os << "null encryption (NEA0, nibble 0)\n";
                break;
            case NasSecurityContextNullEncryptionIndicator::Encrypted:
                os << "non-null encryption (ciphering nibble != 0)\n";
                break;
            default:
                os << "(unexpected)\n";
                break;
        }
    } else {
        if (sec.security_header_type != NASHelperNGAP::kSecurityHeaderTypeInnerNasSecurityAlgorithms) {
            os << indent << "inner_ciphering(from SMC ciphering nibble)=not read (outer security_header_type="
               << static_cast<unsigned>(sec.security_header_type) << ", need "
               << static_cast<unsigned>(NASHelperNGAP::kSecurityHeaderTypeInnerNasSecurityAlgorithms)
               << " for inner SMC algorithms)\n";
        } else {
            os << indent << "inner_ciphering(from SMC ciphering nibble)=not determined (inner not plain SMC)\n";
        }
    }
}

void printPlainNasBreakdown(std::ostream& os, const NASHelperNGAP::PlainNasPrefix& plain, const char* indent) {
    const auto epd = plain.extended_protocol_discriminator;
    os << indent << "EPD=0x" << std::hex << std::setw(2) << std::setfill('0') << static_cast<unsigned>(epd)
       << std::dec << " (" << epdLabel(epd) << ", dec " << static_cast<unsigned>(epd) << ")\n";

    os << indent << "octet1(security header)=0x" << std::hex << std::setw(2) << std::setfill('0')
       << static_cast<unsigned>(plain.octet1) << std::dec << " security_header_type(nibble)=0x" << std::hex
       << static_cast<unsigned>(NASHelperNGAP::securityHeaderTypeFromOctet1(plain.octet1)) << std::dec;
    if (NASHelperNGAP::securityHeaderTypeIndicatesCipheredNasPayload(plain.octet1)) {
        os << " (ciphered per TS 24.501; plain NAS octet layout applied, message type/IEs may be ciphertext)";
    }
    os << '\n';

    if (NASHelperNGAP::is5gsSessionManagementNas(epd)) {
        os << indent << "pdu_session_identity(5GSM octet2)=0x" << std::hex << std::setw(2) << std::setfill('0')
           << static_cast<unsigned>(plain.octet2) << std::dec << '\n';
        os << indent << "procedure_transaction_identity=0x" << std::hex << std::setw(2) << std::setfill('0')
           << static_cast<unsigned>(plain.procedure_transaction_identity) << std::dec << " (5GSM octet3)\n";
        os << indent << "message_type=0x" << std::hex << std::setw(2) << std::setfill('0')
           << static_cast<unsigned>(plain.message_type) << std::dec << " (5GSM octet4)";
        if (const char* desc = NASHelperNGAP::describe5gsNasMessageType(epd, plain.message_type)) {
            os << " — " << desc;
        }
        os << '\n';
        os << indent << "IE octets=" << plain.information_element_octet_count << " preview ";
        printHexPrefix(os, plain.information_elements, plain.information_element_octet_count);
        os << '\n';
        printMobileIdentifierFooterIfAny(os, plain, indent);
        return;
    }

    os << indent << "message_type(5GMM octet2)=0x" << std::hex << std::setw(2) << std::setfill('0')
       << static_cast<unsigned>(plain.message_type) << std::dec;
    if (const char* desc = NASHelperNGAP::describe5gsNasMessageType(epd, plain.message_type)) {
        os << " — " << desc;
    }
    os << '\n';

    if (NASHelperNGAP::is5gsMobilityManagementNas(epd) &&
        plain.message_type == NASHelperNGAP::k5gmmMessageTypeRegistrationRequest) {
        printRegistrationRequestBody(os, plain, indent);
    }
    if (NASHelperNGAP::is5gsMobilityManagementNas(epd) &&
        plain.message_type == NASHelperNGAP::k5gmmMessageTypeRegistrationAccept) {
        printRegistrationAcceptBody(os, plain, indent);
    }
    if (NASHelperNGAP::is5gsMobilityManagementNas(epd) &&
        plain.message_type == NASHelperNGAP::k5gmmMessageTypeUlNasTransport) {
        printUlNasTransportBody(os, plain, indent);
    }
    if (NASHelperNGAP::is5gsMobilityManagementNas(epd) &&
        plain.message_type == NASHelperNGAP::k5gmmMessageTypeDlNasTransport) {
        printDlNasTransportBody(os, plain, indent);
    }
    if (NASHelperNGAP::is5gsMobilityManagementNas(epd) &&
        plain.message_type == NASHelperNGAP::k5gmmMessageTypeDeregistrationRequestUeOriginating) {
        printDeregistrationRequestUeOriginatingBody(os, plain, indent);
    }
    if (NASHelperNGAP::is5gsMobilityManagementNas(epd) &&
        plain.message_type == NASHelperNGAP::k5gmmMessageTypeServiceRequest) {
        printServiceRequestBody(os, plain, indent);
    }
    if (NASHelperNGAP::is5gsMobilityManagementNas(epd) &&
        plain.message_type == NASHelperNGAP::k5gmmMessageTypeServiceAccept) {
        printServiceAcceptBody(os, plain, indent);
    }
    if (NASHelperNGAP::is5gsMobilityManagementNas(epd) &&
        plain.message_type == NASHelperNGAP::k5gmmMessageTypeIdentityRequest) {
        printIdentityRequestBody(os, plain, indent);
    }
    if (NASHelperNGAP::is5gsMobilityManagementNas(epd) &&
        plain.message_type == NASHelperNGAP::k5gmmMessageTypeIdentityResponse) {
        printIdentityResponseBody(os, plain, indent);
    }
    if (NASHelperNGAP::is5gsMobilityManagementNas(epd) &&
        plain.message_type == NASHelperNGAP::k5gmmMessageTypeAuthenticationRequest) {
        printAuthenticationRequestBody(os, plain, indent);
    }
    if (NASHelperNGAP::is5gsMobilityManagementNas(epd) &&
        plain.message_type == NASHelperNGAP::k5gmmMessageTypeAuthenticationResponse) {
        printAuthenticationResponseBody(os, plain, indent);
    }
    if (NASHelperNGAP::is5gsMobilityManagementNas(epd) &&
        plain.message_type == NASHelperNGAP::k5gmmMessageTypeSecurityModeCommand) {
        printSecurityModeCommandBody(os, plain, indent);
    }
    if (NASHelperNGAP::is5gsMobilityManagementNas(epd) &&
        plain.message_type == NASHelperNGAP::k5gmmMessageTypeSecurityModeComplete) {
        printSecurityModeCompleteBody(os, plain, indent);
    }

    os << indent << "IE octets=" << plain.information_element_octet_count << " preview ";
    printHexPrefix(os, plain.information_elements, plain.information_element_octet_count);
    os << '\n';
    printMobileIdentifierFooterIfAny(os, plain, indent);
}

void tryPrintInnerPlainAfterSecurityEnvelope(std::ostream& os,
                                             const NASHelperNGAP::SecurityProtectedNasEnvelope& sec,
                                             const char* indent) {
    NASHelperNGAP::PlainNasPrefix inner{};
    if (NASHelperNGAP::tryParsePlainNasPrefix(sec.inner_nas_octets, sec.inner_nas_octet_count, inner, true)) {
        os << indent << "inner NAS prefix (plain octet layout; see security header note if ciphered)\n";
        printPlainNasBreakdown(os, inner, (std::string(indent) + "  ").c_str());
    } else {
        os << indent << "inner does not match plain NAS prefix (short, wrong security nibble, or ciphered)\n";
    }
}

void printNestedNasMessageContainerIfIei71(std::ostream& os,
                                           std::uint8_t iei,
                                           const std::vector<std::uint8_t>& value,
                                           const char* indent) {
    if (iei != NASHelperNGAP::kIeiNasMessageContainer) {
        return;
    }
    NASHelperNGAP::ContainedNasPduParse nested{};
    const std::string deeper = std::string(indent) + "    ";
    if (!NASHelperNGAP::tryParseNasMessageContainerValueWithEmptyContext(value.data(), value.size(), nested)) {
        os << deeper << "NAS_message_container(0x71): value does not match plain or security-protected NAS layout\n";
        return;
    }
    if (nested.kind == NASHelperNGAP::ContainedNasPduKind::Plain) {
        os << deeper << "NAS_message_container(0x71) inner: plain NAS\n";
        printPlainNasBreakdown(os, nested.plain, (deeper + "  ").c_str());
        return;
    }
    os << deeper << "NAS_message_container(0x71) inner: security-protected NAS (empty SMC context)\n";
    printSecurityProtectedNasEnvelopeBreakdown(os, nested.secured, (deeper + "  ").c_str(), true);
    tryPrintInnerPlainAfterSecurityEnvelope(os, nested.secured, deeper.c_str());
}

void printMobileIdentifierFooterIfAnyS1ap(std::ostream& os,
                                          const NASHelperS1AP::PlainNasPrefix& plain,
                                          const char* indent) {
    const std::vector<std::string> labels = NASHelperS1AP::collectMobileIdentifierLabels(plain);
    if (labels.empty()) {
        return;
    }
    os << indent << "** ";
    for (std::size_t i = 0; i < labels.size(); ++i) {
        if (i > 0U) {
            os << ", ";
        }
        os << labels[i];
    }
    os << '\n';
}

void printAttachRequestBody(std::ostream& os, const NASHelperS1AP::PlainNasPrefix& plain, const char* indent) {
    NASHelperS1AP::AttachRequestInformationElementsParse ar{};
    if (!NASHelperS1AP::tryParseAttachRequestInformationElements(plain.information_elements,
                                                                 plain.information_element_octet_count, ar) ||
        !ar.ok) {
        os << indent << "attach_request_body: parse failed (mandatory chain: attach+KSI, EPS mobile identity LV, UE "
              "network capability LV, ESM message container LV-E)\n";
        return;
    }
    const auto& m = ar.mandatory;
    os << indent << "attach_request_body:\n";
    os << indent << "  EPS_attach_type+NAS_key_set_identifier_octet=0x" << std::hex << std::setw(2) << std::setfill('0')
       << static_cast<unsigned>(m.eps_attach_type_and_nas_key_set_identifier_octet) << std::dec
       << " (EPS attach type bits 3-1=0x" << std::hex
       << static_cast<unsigned>(
              NASHelperS1AP::epsAttachTypeFromAttachRequestOctet(m.eps_attach_type_and_nas_key_set_identifier_octet))
       << ", NAS KSI bits 7-5=0x"
       << static_cast<unsigned>(
              NASHelperS1AP::nasKeySetIdentifierFromAttachRequestOctet(
                  m.eps_attach_type_and_nas_key_set_identifier_octet))
       << ", TSC bit 8="
       << (NASHelperS1AP::attachRequestTypeOfSecurityContextFlag(m.eps_attach_type_and_nas_key_set_identifier_octet)
               ? "1"
               : "0")
       << std::dec << ")\n";
    os << indent << "  EPS_mobile_identity LV value length=" << m.eps_mobile_identity_value_octet_count << " preview ";
    printHexPrefix(os, m.eps_mobile_identity_value, m.eps_mobile_identity_value_octet_count, 24);
    os << '\n';
    {
        const std::string emiIndent = std::string(indent) + "  ";
        NASHelperS1AP::printEpsMobileIdentityValueBreakdown(os, m.eps_mobile_identity_value,
                                                            m.eps_mobile_identity_value_octet_count, emiIndent.c_str());
    }
    os << indent << "  UE_network_capability LV value length=" << m.ue_network_capability_value_octet_count
       << " preview ";
    printHexPrefix(os, m.ue_network_capability_value, m.ue_network_capability_value_octet_count, 16);
    os << '\n';
    os << indent << "  ESM_message_container LV-E value length=" << m.esm_message_container_value_octet_count
       << " preview ";
    printHexPrefix(os, m.esm_message_container_value, m.esm_message_container_value_octet_count, 24);
    os << '\n';
    os << indent << "  mandatory_IE_octets=" << m.mandatory_total_octets << '\n';
    if (!ar.optionals.empty()) {
        os << indent << "  optional_IEs (" << ar.optionals.size() << "):\n";
        for (std::size_t i = 0; i < ar.optionals.size(); ++i) {
            const auto& o = ar.optionals[i];
            os << indent << "    [" << i << "] ";
            switch (o.encoding) {
                case NASHelperS1AP::AttachRequestOptionalInformationElement::Encoding::Tlv:
                    os << "TLV IEI=0x" << std::hex << std::setw(2) << std::setfill('0')
                       << static_cast<unsigned>(o.iei) << std::dec << " value_len=" << o.value.size() << " value ";
                    printHexPrefix(os, o.value.data(), o.value.size(), 16);
                    os << '\n';
                    if (o.iei == 0x50U) {
                        const std::string emiIndent = std::string(indent) + "      ";
                        NASHelperS1AP::printEpsMobileIdentityValueBreakdown(os, o.value.data(), o.value.size(),
                                                                          emiIndent.c_str());
                    }
                    break;
                case NASHelperS1AP::AttachRequestOptionalInformationElement::Encoding::TvFixed:
                    os << "TV IEI=0x" << std::hex << std::setw(2) << std::setfill('0')
                       << static_cast<unsigned>(o.iei) << std::dec << " value ";
                    printHexPrefix(os, o.value.data(), o.value.size(), 12);
                    os << '\n';
                    break;
                case NASHelperS1AP::AttachRequestOptionalInformationElement::Encoding::TvHalfOctetIei:
                    os << "TV(type 1) octet=0x" << std::hex << std::setw(2) << std::setfill('0')
                       << static_cast<unsigned>(o.tv_half_octet) << std::dec << " (IEI high nibble 0x" << std::hex
                       << static_cast<unsigned>(o.iei) << std::dec << ")\n";
                    break;
            }
        }
    }
    if (ar.unparsed_octet_count > 0U && ar.unparsed_begin != nullptr) {
        os << indent << "  unparsed_tail_octets=" << ar.unparsed_octet_count << " ";
        printHexPrefix(os, ar.unparsed_begin, ar.unparsed_octet_count, 24);
        os << '\n';
    }
}

void printEpsAttachAcceptBody(std::ostream& os, const NASHelperS1AP::PlainNasPrefix& plain, const char* indent) {
    NASHelperS1AP::AttachAcceptInformationElementsParse aa{};
    if (!NASHelperS1AP::tryParseAttachAcceptInformationElements(plain.information_elements,
                                                                plain.information_element_octet_count, aa) ||
        !aa.ok) {
        os << indent << "attach_accept_body: parse failed (mandatory chain: EPS attach result+spare, GPRS timer 3 "
              "T3412, TAI list LV 7–97 octets, ESM message container LV-E per table 8.2.1.1)\n";
        return;
    }
    const auto& m = aa.mandatory;
    os << indent << "attach_accept_body (TS 24.301 table 8.2.1.1):\n";
    os << indent << "  EPS_attach_result+spare_octet=0x" << std::hex << std::setw(2) << std::setfill('0')
       << static_cast<unsigned>(m.eps_attach_result_and_spare_octet) << std::dec << " (EPS attach result 9.9.3.4 bits "
                                                                                   "4-1=0x"
       << std::hex
       << static_cast<unsigned>(NASHelperS1AP::epsAttachResultFromAttachAcceptOctet(m.eps_attach_result_and_spare_octet))
       << ", spare 9.9.2.9 bits 8-5=0x"
       << static_cast<unsigned>(
              NASHelperS1AP::attachAcceptSpareHalfOctetHighNibble(m.eps_attach_result_and_spare_octet))
       << std::dec << ")\n";
    os << indent << "  GPRS_timer_3_T3412_octet=0x" << std::hex << std::setw(2) << std::setfill('0')
       << static_cast<unsigned>(m.t3412_gprs_timer_3_octet) << std::dec << " (9.9.3.16)\n";
    os << indent << "  TAI_list LV contents length=" << m.tai_list_value_octet_count << " preview ";
    printHexPrefix(os, m.tai_list_value, m.tai_list_value_octet_count, 24);
    os << '\n';
    os << indent << "  ESM_message_container LV-E value length=" << m.esm_message_container_value_octet_count
       << " preview ";
    printHexPrefix(os, m.esm_message_container_value, m.esm_message_container_value_octet_count, 24);
    os << '\n';
    os << indent << "  mandatory_IE_octets=" << m.mandatory_total_octets << '\n';
    if (!aa.optionals.empty()) {
        os << indent << "  optional_IEs (" << aa.optionals.size() << "):\n";
        for (std::size_t i = 0; i < aa.optionals.size(); ++i) {
            const auto& o = aa.optionals[i];
            os << indent << "    [" << i << "] ";
            switch (o.encoding) {
                case NASHelperS1AP::AttachAcceptOptionalInformationElement::Encoding::Tlv:
                    os << "TLV IEI=0x" << std::hex << std::setw(2) << std::setfill('0')
                       << static_cast<unsigned>(o.iei) << std::dec << " value_len=" << o.value.size() << " value ";
                    printHexPrefix(os, o.value.data(), o.value.size(), 16);
                    os << '\n';
                    if (o.iei == 0x50U) {
                        const std::string emiIndent = std::string(indent) + "      ";
                        NASHelperS1AP::printEpsMobileIdentityValueBreakdown(os, o.value.data(), o.value.size(),
                                                                          emiIndent.c_str());
                    }
                    break;
                case NASHelperS1AP::AttachAcceptOptionalInformationElement::Encoding::TlvE:
                    os << "TLV-E IEI=0x" << std::hex << std::setw(2) << std::setfill('0')
                       << static_cast<unsigned>(o.iei) << std::dec << " value_len=" << o.value.size() << " value ";
                    printHexPrefix(os, o.value.data(), o.value.size(), 16);
                    os << '\n';
                    break;
                case NASHelperS1AP::AttachAcceptOptionalInformationElement::Encoding::TvFixed:
                    os << "TV IEI=0x" << std::hex << std::setw(2) << std::setfill('0')
                       << static_cast<unsigned>(o.iei) << std::dec << " value ";
                    printHexPrefix(os, o.value.data(), o.value.size(), 12);
                    os << '\n';
                    break;
                case NASHelperS1AP::AttachAcceptOptionalInformationElement::Encoding::TvHalfOctetIei:
                    os << "TV(type 1) octet=0x" << std::hex << std::setw(2) << std::setfill('0')
                       << static_cast<unsigned>(o.tv_half_octet) << std::dec << " (IEI high nibble 0x" << std::hex
                       << static_cast<unsigned>(o.iei) << std::dec << ")\n";
                    break;
            }
        }
    }
    if (aa.unparsed_octet_count > 0U && aa.unparsed_begin != nullptr) {
        os << indent << "  unparsed_tail_octets=" << aa.unparsed_octet_count << " ";
        printHexPrefix(os, aa.unparsed_begin, aa.unparsed_octet_count, 24);
        os << '\n';
    }
}

void printEpsAuthenticationRequestBody(std::ostream& os, const NASHelperS1AP::PlainNasPrefix& plain, const char* indent) {
    NASHelperS1AP::AuthenticationRequestInformationElementsParse ar{};
    if (!NASHelperS1AP::tryParseAuthenticationRequestInformationElements(plain.information_elements,
                                                                       plain.information_element_octet_count, ar) ||
        !ar.ok) {
        os << indent << "authentication_request_body: parse failed (mandatory: NAS KSI ASME+spare, RAND 16 octets, AUTN "
              "LV)\n";
        return;
    }
    const auto& m = ar.mandatory;
    os << indent << "authentication_request_body (TS 24.301 table 8.2.7.1):\n";
    os << indent << "  NAS_key_set_identifier_ASME+spare_octet=0x" << std::hex << std::setw(2) << std::setfill('0')
       << static_cast<unsigned>(m.nas_key_set_identifier_asme_and_spare_octet) << std::dec
       << " (NAS KSI ASME bits 7-5=0x" << std::hex
       << static_cast<unsigned>(NASHelperS1AP::nasKeySetIdentifierAsmeFromAuthenticationRequestOctet(
              m.nas_key_set_identifier_asme_and_spare_octet))
       << ", spare bits 4-1=0x"
       << static_cast<unsigned>(
              NASHelperS1AP::authenticationRequestSpareHalfOctet(m.nas_key_set_identifier_asme_and_spare_octet))
       << ", TSC bit 8="
       << (NASHelperS1AP::authenticationRequestTypeOfSecurityContextFlag(m.nas_key_set_identifier_asme_and_spare_octet)
               ? "1"
               : "0")
       << std::dec << ")\n";
    os << indent << "  authentication_parameter_RAND length="
       << NASHelperS1AP::AuthenticationRequestMandatoryFields::kAuthenticationParameterRandOctets << " ";
    printHexPrefix(os, m.authentication_parameter_rand,
                   NASHelperS1AP::AuthenticationRequestMandatoryFields::kAuthenticationParameterRandOctets, 24);
    os << '\n';
    os << indent << "  authentication_parameter_AUTN LV value_len=" << m.authentication_parameter_autn_value_octet_count
       << " ";
    if (m.authentication_parameter_autn_value_octet_count != 16U) {
        os << "(table 8.2.7.1 expects 16) ";
    }
    printHexPrefix(os, m.authentication_parameter_autn_value, m.authentication_parameter_autn_value_octet_count, 24);
    os << '\n';
    os << indent << "  mandatory_IE_octets=" << m.mandatory_total_octets << '\n';
    if (ar.unparsed_octet_count > 0U && ar.unparsed_begin != nullptr) {
        os << indent << "  unparsed_tail_octets=" << ar.unparsed_octet_count << " ";
        printHexPrefix(os, ar.unparsed_begin, ar.unparsed_octet_count, 24);
        os << '\n';
    }
}

void printEpsAuthenticationResponseBody(std::ostream& os, const NASHelperS1AP::PlainNasPrefix& plain, const char* indent) {
    NASHelperS1AP::AuthenticationResponseInformationElementsParse ar{};
    if (!NASHelperS1AP::tryParseAuthenticationResponseInformationElements(plain.information_elements,
                                                                          plain.information_element_octet_count,
                                                                          ar) ||
        !ar.ok) {
        os << indent << "authentication_response_body: parse failed (mandatory authentication response parameter LV; "
              "table 8.2.8.1 expects total 5-17 octets)\n";
        return;
    }
    const auto& m = ar.mandatory;
    os << indent << "authentication_response_body (TS 24.301 table 8.2.8.1):\n";
    os << indent << "  authentication_response_parameter LV value_len=" << m.authentication_response_parameter_value_octet_count
       << " ";
    printHexPrefix(os, m.authentication_response_parameter_value, m.authentication_response_parameter_value_octet_count,
                   24);
    os << '\n';
    os << indent << "  mandatory_IE_octets=" << m.mandatory_total_octets << '\n';
    if (ar.unparsed_octet_count > 0U && ar.unparsed_begin != nullptr) {
        os << indent << "  unparsed_tail_octets=" << ar.unparsed_octet_count << " ";
        printHexPrefix(os, ar.unparsed_begin, ar.unparsed_octet_count, 24);
        os << '\n';
    }
}

void printEpsDetachRequestBody(std::ostream& os, const NASHelperS1AP::PlainNasPrefix& plain, const char* indent) {
    NASHelperS1AP::DetachRequestInformationElementsParse dr{};
    if (!NASHelperS1AP::tryParseDetachRequestInformationElements(plain.information_elements,
                                                                plain.information_element_octet_count, dr) ||
        !dr.ok) {
        os << indent << "detach_request_body: parse failed (mandatory: detach type+NAS KSI octet, EPS mobile identity "
              "LV total 5-12 octets)\n";
        return;
    }
    const auto& m = dr.mandatory;
    os << indent << "detach_request_body (TS 24.301 table 8.2.11.1.1):\n";
    os << indent << "  detach_type+NAS_key_set_identifier_octet=0x" << std::hex << std::setw(2) << std::setfill('0')
       << static_cast<unsigned>(m.detach_type_and_nas_key_set_identifier_octet) << std::dec
       << " (detach type bits 3-1=0x" << std::hex
       << static_cast<unsigned>(
              NASHelperS1AP::detachTypeFromDetachRequestOctet(m.detach_type_and_nas_key_set_identifier_octet))
       << ", NAS KSI bits 7-5=0x"
       << static_cast<unsigned>(
              NASHelperS1AP::nasKeySetIdentifierFromDetachRequestOctet(m.detach_type_and_nas_key_set_identifier_octet))
       << ", TSC bit 8="
       << (NASHelperS1AP::detachRequestTypeOfSecurityContextFlag(m.detach_type_and_nas_key_set_identifier_octet)
               ? "1"
               : "0")
       << std::dec << ")\n";
    os << indent << "  EPS_mobile_identity LV value length=" << m.eps_mobile_identity_value_octet_count << " preview ";
    printHexPrefix(os, m.eps_mobile_identity_value, m.eps_mobile_identity_value_octet_count, 24);
    os << '\n';
    {
        const std::string emiIndent = std::string(indent) + "  ";
        NASHelperS1AP::printEpsMobileIdentityValueBreakdown(os, m.eps_mobile_identity_value,
                                                            m.eps_mobile_identity_value_octet_count, emiIndent.c_str());
    }
    os << indent << "  mandatory_IE_octets=" << m.mandatory_total_octets << '\n';
    if (dr.unparsed_octet_count > 0U && dr.unparsed_begin != nullptr) {
        os << indent << "  unparsed_tail_octets=" << dr.unparsed_octet_count << " ";
        printHexPrefix(os, dr.unparsed_begin, dr.unparsed_octet_count, 24);
        os << '\n';
    }
}

void printEpsDetachAcceptBody(std::ostream& os, const NASHelperS1AP::PlainNasPrefix& plain, const char* indent) {
    NASHelperS1AP::DetachAcceptInformationElementsParse d{};
    if (!NASHelperS1AP::tryParseDetachAcceptInformationElements(plain.information_elements,
                                                               plain.information_element_octet_count, d) ||
        !d.ok) {
        os << indent << "detach_accept_body: parse failed (invalid information element pointer)\n";
        return;
    }
    os << indent << "detach_accept_body (TS 24.301 table 8.2.10.1.1): mandatory_IE_octets="
       << NASHelperS1AP::DetachAcceptInformationElementsParse::kMandatoryInformationElementOctets << '\n';
    if (d.unparsed_octet_count > 0U && d.unparsed_begin != nullptr) {
        os << indent << "  unparsed_tail_octets=" << d.unparsed_octet_count << " ";
        printHexPrefix(os, d.unparsed_begin, d.unparsed_octet_count, 24);
        os << '\n';
    }
}

void printEpsControlPlaneServiceRequestBody(std::ostream& os, const NASHelperS1AP::PlainNasPrefix& plain, const char* indent);
void printEpsDownlinkNasTransportBody(std::ostream& os, const NASHelperS1AP::PlainNasPrefix& plain, const char* indent);
void printEpsUplinkNasTransportBody(std::ostream& os, const NASHelperS1AP::PlainNasPrefix& plain, const char* indent);
void printEpsDownlinkGenericNasTransportBody(std::ostream& os, const NASHelperS1AP::PlainNasPrefix& plain, const char* indent);
void printEpsUplinkGenericNasTransportBody(std::ostream& os, const NASHelperS1AP::PlainNasPrefix& plain, const char* indent);
void printEpsEmmInformationBody(std::ostream& os, const NASHelperS1AP::PlainNasPrefix& plain, const char* indent);
void printEpsGutiReallocationCommandBody(std::ostream& os, const NASHelperS1AP::PlainNasPrefix& plain, const char* indent);
void printEpsIdentityRequestBody(std::ostream& os, const NASHelperS1AP::PlainNasPrefix& plain, const char* indent);
void printEpsIdentityResponseBody(std::ostream& os, const NASHelperS1AP::PlainNasPrefix& plain, const char* indent);
void printEpsSecurityModeCommandBody(std::ostream& os, const NASHelperS1AP::PlainNasPrefix& plain, const char* indent);
void printEpsSecurityModeCompleteBody(std::ostream& os, const NASHelperS1AP::PlainNasPrefix& plain, const char* indent);
void printEpsServiceAcceptBody(std::ostream& os, const NASHelperS1AP::PlainNasPrefix& plain, const char* indent);
void printEpsTrackingAreaUpdateRequestBody(std::ostream& os, const NASHelperS1AP::PlainNasPrefix& plain, const char* indent);
void printEpsTrackingAreaUpdateAcceptBody(std::ostream& os, const NASHelperS1AP::PlainNasPrefix& plain, const char* indent);

void printPlainNasBreakdownS1ap(std::ostream& os, const NASHelperS1AP::PlainNasPrefix& plain, const char* indent) {
    const auto pd = plain.extended_protocol_discriminator;
    os << indent << "plain NAS (TS 24.301 item 1): (a) PD; (b) bearer (ESM only) or security header type; "
       << "(c) PTI only if ESM; (d) message type; (e) other IEs\n";

    os << indent << "(a) protocol_discriminator=0x" << std::hex << std::setw(1) << std::setfill('0')
       << static_cast<unsigned>(pd) << std::dec << " (" << pdLabelS1ap(pd) << ")\n";

    os << indent << "(a)+(b) first octet=0x" << std::hex << std::setw(2) << std::setfill('0')
       << static_cast<unsigned>(plain.octet1) << std::dec
       << " — table 9.3.1: (b) security header type bits 8–5=0x" << std::hex
       << static_cast<unsigned>(NASHelperS1AP::securityHeaderTypeFromOctet1(plain.octet1)) << std::dec;
    if (const char* sh = NASHelperS1AP::describeEpsSecurityHeaderTypeTable931(
            NASHelperS1AP::securityHeaderTypeFromOctet1(plain.octet1))) {
        os << " (" << sh << ')';
    }
    os << "; (a) PD bits 4–1";
    if (NASHelperS1AP::securityHeaderTypeIndicatesCipheredNasPayload(plain.octet1)) {
        os << " — ciphered/partially ciphered per table 9.3.1; plain layout still applied; (d)/(e) may be ciphertext";
    }
    os << '\n';

    if (NASHelperS1AP::isEpsSessionManagementNas(pd)) {
        os << indent << "(b) EPS bearer identity + (a) PD in second octet=0x" << std::hex << std::setw(2)
           << std::setfill('0') << static_cast<unsigned>(plain.octet2) << std::dec << " (ESM header octet 2)\n";
        os << indent << "(c) procedure_transaction_identity=0x" << std::hex << std::setw(2) << std::setfill('0')
           << static_cast<unsigned>(plain.procedure_transaction_identity) << std::dec << " (ESM header octet 3)\n";
        os << indent << "(d) message_type=0x" << std::hex << std::setw(2) << std::setfill('0')
           << static_cast<unsigned>(plain.message_type) << std::dec << " (ESM header octet 4)";
        if (const char* desc = NASHelperS1AP::describeEpsNasMessageType(pd, plain.message_type)) {
            os << " — " << desc;
        }
        os << '\n';
        os << indent << "(e) other IEs, octets=" << plain.information_element_octet_count << " preview ";
        printHexPrefix(os, plain.information_elements, plain.information_element_octet_count);
        os << '\n';
        printMobileIdentifierFooterIfAnyS1ap(os, plain, indent);
        return;
    }

    os << indent
       << "(c) procedure_transaction_identity: not used for plain EMM (bearer and PTI apply only to ESM, PD 2)\n";
    os << indent << "(d) message_type=0x" << std::hex << std::setw(2) << std::setfill('0')
       << static_cast<unsigned>(plain.message_type) << std::dec << " (EMM header octet 2)";
    if (const char* desc = NASHelperS1AP::describeEpsNasMessageType(pd, plain.message_type)) {
        os << " — " << desc;
    }
    os << '\n';

    if (NASHelperS1AP::isEpsMobilityManagementNas(pd) &&
        plain.message_type == NASHelperS1AP::kEmmMessageTypeAttachRequest) {
        printAttachRequestBody(os, plain, indent);
    }
    if (NASHelperS1AP::isEpsMobilityManagementNas(pd) &&
        plain.message_type == NASHelperS1AP::kEmmMessageTypeAttachAccept) {
        printEpsAttachAcceptBody(os, plain, indent);
    }
    if (NASHelperS1AP::isEpsMobilityManagementNas(pd) &&
        plain.message_type == NASHelperS1AP::kEmmMessageTypeAuthenticationRequest) {
        printEpsAuthenticationRequestBody(os, plain, indent);
    }
    if (NASHelperS1AP::isEpsMobilityManagementNas(pd) &&
        plain.message_type == NASHelperS1AP::kEmmMessageTypeAuthenticationResponse) {
        printEpsAuthenticationResponseBody(os, plain, indent);
    }
    if (NASHelperS1AP::isEpsMobilityManagementNas(pd) &&
        plain.message_type == NASHelperS1AP::kEmmMessageTypeDetachRequest) {
        printEpsDetachRequestBody(os, plain, indent);
    }
    if (NASHelperS1AP::isEpsMobilityManagementNas(pd) &&
        plain.message_type == NASHelperS1AP::kEmmMessageTypeDetachAccept) {
        printEpsDetachAcceptBody(os, plain, indent);
    }
    if (NASHelperS1AP::isEpsMobilityManagementNas(pd) &&
        plain.message_type == NASHelperS1AP::kEmmMessageTypeControlPlaneServiceRequest) {
        printEpsControlPlaneServiceRequestBody(os, plain, indent);
    }
    if (NASHelperS1AP::isEpsMobilityManagementNas(pd) &&
        plain.message_type == NASHelperS1AP::kEmmMessageTypeServiceAccept) {
        printEpsServiceAcceptBody(os, plain, indent);
    }
    if (NASHelperS1AP::isEpsMobilityManagementNas(pd) &&
        plain.message_type == NASHelperS1AP::kEmmMessageTypeTrackingAreaUpdateRequest) {
        printEpsTrackingAreaUpdateRequestBody(os, plain, indent);
    }
    if (NASHelperS1AP::isEpsMobilityManagementNas(pd) &&
        plain.message_type == NASHelperS1AP::kEmmMessageTypeTrackingAreaUpdateAccept) {
        printEpsTrackingAreaUpdateAcceptBody(os, plain, indent);
    }
    if (NASHelperS1AP::isEpsMobilityManagementNas(pd) &&
        plain.message_type == NASHelperS1AP::kEmmMessageTypeDownlinkNasTransport) {
        printEpsDownlinkNasTransportBody(os, plain, indent);
    }
    if (NASHelperS1AP::isEpsMobilityManagementNas(pd) &&
        plain.message_type == NASHelperS1AP::kEmmMessageTypeUplinkNasTransport) {
        printEpsUplinkNasTransportBody(os, plain, indent);
    }
    if (NASHelperS1AP::isEpsMobilityManagementNas(pd) &&
        plain.message_type == NASHelperS1AP::kEmmMessageTypeDownlinkGenericNasTransport) {
        printEpsDownlinkGenericNasTransportBody(os, plain, indent);
    }
    if (NASHelperS1AP::isEpsMobilityManagementNas(pd) &&
        plain.message_type == NASHelperS1AP::kEmmMessageTypeUplinkGenericNasTransport) {
        printEpsUplinkGenericNasTransportBody(os, plain, indent);
    }
    if (NASHelperS1AP::isEpsMobilityManagementNas(pd) &&
        plain.message_type == NASHelperS1AP::kEmmMessageTypeEmmInformation) {
        printEpsEmmInformationBody(os, plain, indent);
    }
    if (NASHelperS1AP::isEpsMobilityManagementNas(pd) &&
        plain.message_type == NASHelperS1AP::kEmmMessageTypeGutiReallocationCommand) {
        printEpsGutiReallocationCommandBody(os, plain, indent);
    }
    if (NASHelperS1AP::isEpsMobilityManagementNas(pd) &&
        plain.message_type == NASHelperS1AP::kEmmMessageTypeIdentityRequest) {
        printEpsIdentityRequestBody(os, plain, indent);
    }
    if (NASHelperS1AP::isEpsMobilityManagementNas(pd) &&
        plain.message_type == NASHelperS1AP::kEmmMessageTypeIdentityResponse) {
        printEpsIdentityResponseBody(os, plain, indent);
    }
    if (NASHelperS1AP::isEpsMobilityManagementNas(pd) &&
        plain.message_type == NASHelperS1AP::kEmmMessageTypeSecurityModeCommand) {
        printEpsSecurityModeCommandBody(os, plain, indent);
    }
    if (NASHelperS1AP::isEpsMobilityManagementNas(pd) &&
        plain.message_type == NASHelperS1AP::kEmmMessageTypeSecurityModeComplete) {
        printEpsSecurityModeCompleteBody(os, plain, indent);
    }

    os << indent << "(e) other IEs, octets=" << plain.information_element_octet_count << " preview ";
    printHexPrefix(os, plain.information_elements, plain.information_element_octet_count);
    os << '\n';
    printMobileIdentifierFooterIfAnyS1ap(os, plain, indent);
}

void tryPrintInnerPlainAfterSecurityEnvelopeS1ap(std::ostream& os,
                                                 const NASHelperS1AP::SecurityProtectedNasEnvelope& sec,
                                                 const char* indent);

void printSecurityProtectedNasEnvelopeBreakdownS1ap(std::ostream& os,
                                                    const NASHelperS1AP::SecurityProtectedNasEnvelope& sec,
                                                    const char* indent,
                                                    bool nasMessageContainerEmptyContext) {
    if (nasMessageContainerEmptyContext) {
        os << indent
           << "preceding_message_not_from_stream(parser has no prior SMC; NAS message container IE)=none\n";
    } else if (sec.preceding_message_nas_security_algorithms_octet.has_value()) {
        const std::uint8_t p = *sec.preceding_message_nas_security_algorithms_octet;
        os << indent << "preceding_message(from prior SMC) nas_security_algorithms_octet=0x" << std::hex
           << std::setw(2) << std::setfill('0') << static_cast<unsigned>(p) << std::dec;
        if (sec.preceding_message_ciphering_indicator.has_value()) {
            os << " preceding_ciphering=";
            switch (*sec.preceding_message_ciphering_indicator) {
                case NasSecurityContextNullEncryptionIndicator::NullEncryptionActive:
                    os << "null encryption (EEA0)\n";
                    break;
                case NasSecurityContextNullEncryptionIndicator::Encrypted:
                    os << "non-null encryption\n";
                    break;
                default:
                    os << "other\n";
                    break;
            }
        } else {
            os << '\n';
        }
    } else {
        os << indent << "preceding_message(from prior SMC)=none yet\n";
    }
    os << indent
       << "security-protected outer (TS 24.301): (a) PD; (b) security header type; (c) MAC; (d) sequence number; "
          "(e) payload after (d)\n";
    os << indent
       << "  generic item 2: (e) = plain NAS (item 1). EMM TRANSPORT: same (a)–(d), (e) = optional data container "
          "(not necessarily item 1)\n";
    os << indent << "(a) protocol_discriminator=0x" << std::hex << std::setw(1) << std::setfill('0')
       << static_cast<unsigned>(sec.extended_protocol_discriminator) << std::dec << '\n';
    os << indent << "(a)+(b) first octet=0x" << std::hex << std::setw(2) << std::setfill('0')
       << static_cast<unsigned>(sec.octet1_security_header) << std::dec
       << " — table 9.3.1: (b) bits 8–5=0x" << std::hex
       << static_cast<unsigned>(sec.security_header_type) << std::dec;
    if (const char* sh = NASHelperS1AP::describeEpsSecurityHeaderTypeTable931(sec.security_header_type)) {
        os << " (" << sh << ')';
    }
    const std::uint8_t secNorm = NASHelperS1AP::securityHeaderTypeNormalizedTable931(sec.security_header_type);
    if (secNorm != sec.security_header_type) {
        os << "; NOTE 3 normalized (b)=0x" << std::hex << static_cast<unsigned>(secNorm) << std::dec;
    }
    os << "; (a) PD bits 4–1\n";
    os << indent << "(c) message_authentication_code(4 octets)=";
    os << std::hex << std::setfill('0');
    for (std::size_t i = 0; i < sec.message_authentication_code.size(); ++i) {
        os << std::setw(2) << static_cast<unsigned>(sec.message_authentication_code[i]);
    }
    os << std::dec << '\n';
    os << indent << "(d) sequence_number=0x" << std::hex << std::setw(2) << std::setfill('0')
       << static_cast<unsigned>(sec.sequence_number) << std::dec << '\n';
    if (NASHelperS1AP::isEpsMobilityManagementNas(sec.extended_protocol_discriminator)) {
        os << indent << "(e) octets after (d), count=" << sec.inner_nas_octet_count
           << " — plain NAS item 1 or EMM TRANSPORT optional data container; preview ";
    } else {
        os << indent << "(e) plain NAS (item 1) or payload, octets=" << sec.inner_nas_octet_count << " preview ";
    }
    printHexPrefix(os, sec.inner_nas_octets, sec.inner_nas_octet_count);
    os << '\n';
    if (NASHelperS1AP::isEpsMobilityManagementNas(sec.extended_protocol_discriminator) &&
        sec.security_header_type == NASHelperS1AP::kSecurityHeaderTypeEmmTransport) {
        NASHelperS1AP::EmmTransportMessageContentParse emm{};
        if (NASHelperS1AP::tryParseEmmTransportMessageContent(sec.inner_nas_octets, sec.inner_nas_octet_count, emm) &&
            emm.ok) {
            os << indent << "EMM_TRANSPORT message body (TS 24.301 table 8.2.35.1.1, after sequence number):\n";
            if (emm.has_data_container) {
                os << indent << "  data_container IEI=0x" << std::hex << std::setw(2) << std::setfill('0')
                   << static_cast<unsigned>(NASHelperS1AP::kIeiEmmTransportDataContainer) << std::dec
                   << " value_len=" << emm.data_container_value_octet_count << " value ";
                printHexPrefix(os, emm.data_container_value, emm.data_container_value_octet_count, 16);
                os << '\n';
                if (emm.data_container_value != nullptr && emm.data_container_value_octet_count > 0U) {
                    const std::string deeper = std::string(indent) + "  ";
                    NASHelperS1AP::ContainedNasPduParse nested{};
                    if (NASHelperS1AP::tryParseNasMessageContainerValueWithEmptyContext(
                            emm.data_container_value, emm.data_container_value_octet_count, nested)) {
                        if (nested.kind == NASHelperS1AP::ContainedNasPduKind::Plain) {
                            os << deeper << "data_container value: inner plain NAS\n";
                            printPlainNasBreakdownS1ap(os, nested.plain, (deeper + "  ").c_str());
                        } else {
                            os << deeper << "data_container value: security-protected NAS (empty SMC context)\n";
                            printSecurityProtectedNasEnvelopeBreakdownS1ap(os, nested.secured, (deeper + "  ").c_str(),
                                                                             true);
                            tryPrintInnerPlainAfterSecurityEnvelopeS1ap(os, nested.secured, deeper.c_str());
                        }
                    } else {
                        NASHelperS1AP::PlainNasPrefix inner{};
                        if (NASHelperS1AP::tryParsePlainNasPrefix(emm.data_container_value,
                                                                  emm.data_container_value_octet_count, inner, true)) {
                            os << deeper << "data_container value: plain NAS layout\n";
                            printPlainNasBreakdownS1ap(os, inner, (deeper + "  ").c_str());
                        }
                    }
                }
            } else if (emm.unparsed_octet_count > 0U && emm.unparsed_begin != nullptr) {
                os << indent << "  no leading data_container IEI 0x" << std::hex << std::setw(2) << std::setfill('0')
                   << static_cast<unsigned>(NASHelperS1AP::kIeiEmmTransportDataContainer) << std::dec
                   << " (min 2 octets when present); remainder octets=" << emm.unparsed_octet_count << " ";
                printHexPrefix(os, emm.unparsed_begin, emm.unparsed_octet_count, 16);
                os << '\n';
            } else {
                os << indent << "  data_container: absent (no octets after sequence number)\n";
            }
        }
    }
    if (sec.inner_nas_security_algorithms_octet.has_value()) {
        const std::uint8_t ialg = *sec.inner_nas_security_algorithms_octet;
        os << indent << "inner_nas_security_algorithms_octet(this PDU inner SMC)=0x" << std::hex << std::setw(2)
           << std::setfill('0') << static_cast<unsigned>(ialg) << std::dec << '\n';
    }
    if (sec.inner_ciphering_indicator.has_value()) {
        os << indent << "inner_ciphering(from SMC ciphering nibble)=";
        switch (*sec.inner_ciphering_indicator) {
            case NasSecurityContextNullEncryptionIndicator::NullEncryptionActive:
                os << "null encryption (EEA0, nibble 0)\n";
                break;
            case NasSecurityContextNullEncryptionIndicator::Encrypted:
                os << "non-null encryption (ciphering nibble != 0)\n";
                break;
            default:
                os << "(unexpected)\n";
                break;
        }
    } else {
        if (sec.security_header_type != NASHelperS1AP::kSecurityHeaderTypeInnerNasSecurityAlgorithms) {
            os << indent << "inner_ciphering(from SMC ciphering nibble)=not read (outer security_header_type="
               << static_cast<unsigned>(sec.security_header_type) << ", need "
               << static_cast<unsigned>(NASHelperS1AP::kSecurityHeaderTypeInnerNasSecurityAlgorithms)
               << " for inner SMC algorithms)\n";
        } else {
            os << indent << "inner_ciphering(from SMC ciphering nibble)=not determined (inner not plain SMC)\n";
        }
    }
}

void tryPrintInnerPlainAfterSecurityEnvelopeS1ap(std::ostream& os,
                                                 const NASHelperS1AP::SecurityProtectedNasEnvelope& sec,
                                                 const char* indent) {
    NASHelperS1AP::PlainNasPrefix inner{};
    if (NASHelperS1AP::tryParsePlainNasPrefix(sec.inner_nas_octets, sec.inner_nas_octet_count, inner, true)) {
        os << indent
           << "inner plain NAS (item 1) decoded with plain octet layout (see security header note if ciphered)\n";
        if (NASHelperS1AP::isEpsMobilityManagementNas(inner.extended_protocol_discriminator) &&
            NASHelperS1AP::isEmmNasTransportMessageType(inner.message_type)) {
            os << indent << "inner is EMM DL/UL NAS or generic NAS transport (table 9.8.1); outer secured PDU (e) may "
                          "be optional data container per TS 24.301 before deciphering\n";
        }
        printPlainNasBreakdownS1ap(os, inner, (std::string(indent) + "  ").c_str());
    } else {
        os << indent << "inner does not match plain EPS NAS prefix (short, wrong security nibble, or ciphered)\n";
        if (NASHelperS1AP::isEpsMobilityManagementNas(sec.extended_protocol_discriminator)) {
            os << indent
               << "if outer is EMM TRANSPORT, (e) is optional data container (TS 24.301), not necessarily item 1\n";
        }
    }
}

namespace {

void printNestedS1apNasPduFromContainerValue(std::ostream& os,
                                           const std::uint8_t* value,
                                           std::size_t len,
                                           const char* indent,
                                           const char* containerDescription) {
    if (value == nullptr || len == 0U) {
        return;
    }
    NASHelperS1AP::ContainedNasPduParse nested{};
    const std::string deeper = std::string(indent) + "  ";
    if (!NASHelperS1AP::tryParseNasMessageContainerValueWithEmptyContext(value, len, nested)) {
        os << deeper << containerDescription
           << " value: does not match plain or security-protected EPS NAS layout\n";
        return;
    }
    if (nested.kind == NASHelperS1AP::ContainedNasPduKind::Plain) {
        os << deeper << containerDescription << " inner: plain NAS\n";
        printPlainNasBreakdownS1ap(os, nested.plain, (deeper + "  ").c_str());
        return;
    }
    os << deeper << containerDescription << " inner: security-protected NAS (empty SMC context)\n";
    printSecurityProtectedNasEnvelopeBreakdownS1ap(os, nested.secured, (deeper + "  ").c_str(), true);
    tryPrintInnerPlainAfterSecurityEnvelopeS1ap(os, nested.secured, deeper.c_str());
}

void printNestedEpsDlNasMessageContainerValue(std::ostream& os,
                                              const std::uint8_t* value,
                                              std::size_t len,
                                              const char* indent) {
    printNestedS1apNasPduFromContainerValue(os, value, len, indent, "NAS_message_container (9.9.3.22)");
}

}  // namespace

void printEpsDownlinkNasTransportBody(std::ostream& os, const NASHelperS1AP::PlainNasPrefix& plain, const char* indent) {
    NASHelperS1AP::DownlinkNasTransportInformationElementsParse dl{};
    if (!NASHelperS1AP::tryParseDownlinkNasTransportInformationElements(plain.information_elements,
                                                                       plain.information_element_octet_count, dl) ||
        !dl.ok) {
        os << indent << "downlink_nas_transport_body: parse failed (mandatory NAS message container LV; table 8.2.12.1 "
              "expects total 3-252 octets)\n";
        return;
    }
    const auto& m = dl.mandatory;
    os << indent << "downlink_nas_transport_body (TS 24.301 table 8.2.12.1):\n";
    os << indent << "  NAS_message_container LV value_len=" << m.nas_message_container_value_octet_count << " preview ";
    printHexPrefix(os, m.nas_message_container_value, m.nas_message_container_value_octet_count, 24);
    os << '\n';
    printNestedEpsDlNasMessageContainerValue(os, m.nas_message_container_value, m.nas_message_container_value_octet_count,
                                             indent);
    os << indent << "  mandatory_IE_octets=" << m.mandatory_total_octets << '\n';
    if (dl.unparsed_octet_count > 0U && dl.unparsed_begin != nullptr) {
        os << indent << "  unparsed_tail_octets=" << dl.unparsed_octet_count << " ";
        printHexPrefix(os, dl.unparsed_begin, dl.unparsed_octet_count, 24);
        os << '\n';
    }
}

void printEpsUplinkNasTransportBody(std::ostream& os, const NASHelperS1AP::PlainNasPrefix& plain, const char* indent) {
    NASHelperS1AP::UplinkNasTransportInformationElementsParse ul{};
    if (!NASHelperS1AP::tryParseUplinkNasTransportInformationElements(plain.information_elements,
                                                                      plain.information_element_octet_count, ul) ||
        !ul.ok) {
        os << indent << "uplink_nas_transport_body: parse failed (mandatory NAS message container LV; table 8.2.30.1 "
              "expects total 3-252 octets)\n";
        return;
    }
    const auto& m = ul.mandatory;
    os << indent << "uplink_nas_transport_body (TS 24.301 table 8.2.30.1):\n";
    os << indent << "  NAS_message_container LV value_len=" << m.nas_message_container_value_octet_count << " preview ";
    printHexPrefix(os, m.nas_message_container_value, m.nas_message_container_value_octet_count, 24);
    os << '\n';
    printNestedEpsDlNasMessageContainerValue(os, m.nas_message_container_value, m.nas_message_container_value_octet_count,
                                             indent);
    os << indent << "  mandatory_IE_octets=" << m.mandatory_total_octets << '\n';
    if (ul.unparsed_octet_count > 0U && ul.unparsed_begin != nullptr) {
        os << indent << "  unparsed_tail_octets=" << ul.unparsed_octet_count << " ";
        printHexPrefix(os, ul.unparsed_begin, ul.unparsed_octet_count, 24);
        os << '\n';
    }
}

void printEpsControlPlaneServiceRequestBody(std::ostream& os, const NASHelperS1AP::PlainNasPrefix& plain, const char* indent) {
    NASHelperS1AP::ControlPlaneServiceRequestInformationElementsParse cpsr{};
    if (!NASHelperS1AP::tryParseControlPlaneServiceRequestInformationElements(plain.information_elements,
                                                                              plain.information_element_octet_count,
                                                                              cpsr) ||
        !cpsr.ok) {
        os << indent << "control_plane_service_request_body: parse failed (mandatory: control plane service type+NAS "
              "KSI octet per table 8.2.33.1)\n";
        return;
    }
    const auto& m = cpsr.mandatory;
    os << indent << "control_plane_service_request_body (TS 24.301 table 8.2.33.1):\n";
    os << indent << "  control_plane_service_type+NAS_key_set_identifier_octet=0x" << std::hex << std::setw(2)
       << std::setfill('0') << static_cast<unsigned>(m.control_plane_service_type_and_nas_key_set_identifier_octet)
       << std::dec << " (service type 9.9.3.47 bits 3-1=0x" << std::hex
       << static_cast<unsigned>(NASHelperS1AP::controlPlaneServiceTypeFromControlPlaneServiceRequestOctet(
              m.control_plane_service_type_and_nas_key_set_identifier_octet))
       << ", NAS KSI bits 7-5=0x"
       << static_cast<unsigned>(NASHelperS1AP::nasKeySetIdentifierFromControlPlaneServiceRequestOctet(
              m.control_plane_service_type_and_nas_key_set_identifier_octet))
       << ", TSC bit 8="
       << (NASHelperS1AP::controlPlaneServiceRequestTypeOfSecurityContextFlag(
               m.control_plane_service_type_and_nas_key_set_identifier_octet)
               ? "1"
               : "0")
       << std::dec << ")\n";
    os << indent << "  mandatory_IE_octets=" << m.mandatory_total_octets << '\n';
    if (!cpsr.optionals.empty()) {
        os << indent << "  optional_IEs (" << cpsr.optionals.size() << "):\n";
        const std::string deeper = std::string(indent) + "    ";
        for (std::size_t i = 0; i < cpsr.optionals.size(); ++i) {
            const auto& o = cpsr.optionals[i];
            os << indent << "    [" << i << "] ";
            switch (o.encoding) {
                case NASHelperS1AP::ControlPlaneServiceRequestOptionalInformationElement::Encoding::Tlv:
                    os << "TLV IEI=0x" << std::hex << std::setw(2) << std::setfill('0')
                       << static_cast<unsigned>(o.iei) << std::dec << " value_len=" << o.value.size() << " value ";
                    printHexPrefix(os, o.value.data(), o.value.size(), 16);
                    os << '\n';
                    if (o.iei == 0x67U) {
                        printNestedEpsDlNasMessageContainerValue(os, o.value.data(), o.value.size(), indent);
                    }
                    break;
                case NASHelperS1AP::ControlPlaneServiceRequestOptionalInformationElement::Encoding::TlvE:
                    os << "TLV-E IEI=0x" << std::hex << std::setw(2) << std::setfill('0')
                       << static_cast<unsigned>(o.iei) << std::dec << " (ESM message container 9.9.3.15) value_len="
                       << o.value.size() << " value ";
                    printHexPrefix(os, o.value.data(), o.value.size(), 16);
                    os << '\n';
                    if (o.iei == 0x78U) {
                        NASHelperS1AP::PlainNasPrefix inner{};
                        if (NASHelperS1AP::tryParsePlainNasPrefix(o.value.data(), o.value.size(), inner)) {
                            os << deeper << "ESM_message_container inner: plain NAS layout\n";
                            printPlainNasBreakdownS1ap(os, inner, (deeper + "  ").c_str());
                        }
                    }
                    break;
                case NASHelperS1AP::ControlPlaneServiceRequestOptionalInformationElement::Encoding::TvHalfOctetIei:
                    os << "TV(type 1) octet=0x" << std::hex << std::setw(2) << std::setfill('0')
                       << static_cast<unsigned>(o.tv_half_octet) << std::dec << " (IEI high nibble 0x" << std::hex
                       << static_cast<unsigned>(o.iei) << std::dec << ")\n";
                    break;
            }
        }
    }
    if (cpsr.unparsed_octet_count > 0U && cpsr.unparsed_begin != nullptr) {
        os << indent << "  unparsed_tail_octets=" << cpsr.unparsed_octet_count << " ";
        printHexPrefix(os, cpsr.unparsed_begin, cpsr.unparsed_octet_count, 24);
        os << '\n';
    }
}

void printEpsDownlinkGenericNasTransportBody(std::ostream& os, const NASHelperS1AP::PlainNasPrefix& plain, const char* indent) {
    NASHelperS1AP::DownlinkGenericNasTransportInformationElementsParse dg{};
    if (!NASHelperS1AP::tryParseDownlinkGenericNasTransportInformationElements(plain.information_elements,
                                                                               plain.information_element_octet_count,
                                                                               dg) ||
        !dg.ok) {
        os << indent << "downlink_generic_nas_transport_body: parse failed (mandatory: generic message container type, "
              "generic message container LV-E per table 8.2.31.1)\n";
        return;
    }
    const auto& m = dg.mandatory;
    os << indent << "downlink_generic_nas_transport_body (TS 24.301 table 8.2.31.1):\n";
    os << indent << "  generic_message_container_type=0x" << std::hex << std::setw(2) << std::setfill('0')
       << static_cast<unsigned>(m.generic_message_container_type) << std::dec << " (9.9.3.42)\n";
    os << indent << "  generic_message_container LV-E value_len=" << m.generic_message_container_value_octet_count
       << " preview ";
    printHexPrefix(os, m.generic_message_container_value, m.generic_message_container_value_octet_count, 24);
    os << '\n';
    os << indent << "  mandatory_IE_octets=" << m.mandatory_total_octets << '\n';
    if (!dg.optionals.empty()) {
        os << indent << "  optional_IEs (" << dg.optionals.size() << "):\n";
        for (std::size_t i = 0; i < dg.optionals.size(); ++i) {
            const auto& o = dg.optionals[i];
            os << indent << "    [" << i << "] TLV IEI=0x" << std::hex << std::setw(2) << std::setfill('0')
               << static_cast<unsigned>(o.iei) << std::dec << " value_len=" << o.value.size()
               << " (Additional information 9.9.2.0) value ";
            printHexPrefix(os, o.value.data(), o.value.size(), 16);
            os << '\n';
        }
    }
    if (dg.unparsed_octet_count > 0U && dg.unparsed_begin != nullptr) {
        os << indent << "  unparsed_tail_octets=" << dg.unparsed_octet_count << " ";
        printHexPrefix(os, dg.unparsed_begin, dg.unparsed_octet_count, 24);
        os << '\n';
    }
}

void printEpsUplinkGenericNasTransportBody(std::ostream& os, const NASHelperS1AP::PlainNasPrefix& plain, const char* indent) {
    NASHelperS1AP::UplinkGenericNasTransportInformationElementsParse ug{};
    if (!NASHelperS1AP::tryParseUplinkGenericNasTransportInformationElements(plain.information_elements,
                                                                           plain.information_element_octet_count,
                                                                           ug) ||
        !ug.ok) {
        os << indent << "uplink_generic_nas_transport_body: parse failed (mandatory: generic message container type, "
              "generic message container LV-E per table 8.2.32.1)\n";
        return;
    }
    const auto& m = ug.mandatory;
    os << indent << "uplink_generic_nas_transport_body (TS 24.301 table 8.2.32.1):\n";
    os << indent << "  generic_message_container_type=0x" << std::hex << std::setw(2) << std::setfill('0')
       << static_cast<unsigned>(m.generic_message_container_type) << std::dec << " (9.9.3.42)\n";
    os << indent << "  generic_message_container LV-E value_len=" << m.generic_message_container_value_octet_count
       << " preview ";
    printHexPrefix(os, m.generic_message_container_value, m.generic_message_container_value_octet_count, 24);
    os << '\n';
    os << indent << "  mandatory_IE_octets=" << m.mandatory_total_octets << '\n';
    if (!ug.optionals.empty()) {
        os << indent << "  optional_IEs (" << ug.optionals.size() << "):\n";
        for (std::size_t i = 0; i < ug.optionals.size(); ++i) {
            const auto& o = ug.optionals[i];
            os << indent << "    [" << i << "] TLV IEI=0x" << std::hex << std::setw(2) << std::setfill('0')
               << static_cast<unsigned>(o.iei) << std::dec << " value_len=" << o.value.size()
               << " (Additional information 9.9.2.0) value ";
            printHexPrefix(os, o.value.data(), o.value.size(), 16);
            os << '\n';
        }
    }
    if (ug.unparsed_octet_count > 0U && ug.unparsed_begin != nullptr) {
        os << indent << "  unparsed_tail_octets=" << ug.unparsed_octet_count << " ";
        printHexPrefix(os, ug.unparsed_begin, ug.unparsed_octet_count, 24);
        os << '\n';
    }
}

void printEpsEmmInformationBody(std::ostream& os, const NASHelperS1AP::PlainNasPrefix& plain, const char* indent) {
    NASHelperS1AP::EmmInformationInformationElementsParse em{};
    if (!NASHelperS1AP::tryParseEmmInformationInformationElements(plain.information_elements,
                                                                plain.information_element_octet_count, em) || !em.ok) {
        os << indent << "emm_information_body: parse failed (invalid information element pointer)\n";
        return;
    }
    os << indent << "emm_information_body (TS 24.301 table 8.2.13.1):\n";
    if (!em.optionals.empty()) {
        os << indent << "  optional_IEs (" << em.optionals.size() << "):\n";
        for (std::size_t i = 0; i < em.optionals.size(); ++i) {
            const auto& o = em.optionals[i];
            os << indent << "    [" << i << "] ";
            switch (o.encoding) {
                case NASHelperS1AP::EmmInformationOptionalInformationElement::Encoding::Tlv:
                    os << "TLV IEI=0x" << std::hex << std::setw(2) << std::setfill('0')
                       << static_cast<unsigned>(o.iei) << std::dec << " value_len=" << o.value.size() << " value ";
                    printHexPrefix(os, o.value.data(), o.value.size(), 16);
                    os << '\n';
                    break;
                case NASHelperS1AP::EmmInformationOptionalInformationElement::Encoding::TvFixed:
                    os << "TV IEI=0x" << std::hex << std::setw(2) << std::setfill('0')
                       << static_cast<unsigned>(o.iei) << std::dec << " value ";
                    printHexPrefix(os, o.value.data(), o.value.size(), 16);
                    os << '\n';
                    break;
            }
        }
    }
    if (em.unparsed_octet_count > 0U && em.unparsed_begin != nullptr) {
        os << indent << "  unparsed_tail_octets=" << em.unparsed_octet_count << " ";
        printHexPrefix(os, em.unparsed_begin, em.unparsed_octet_count, 24);
        os << '\n';
    }
}

void printEpsIdentityRequestBody(std::ostream& os, const NASHelperS1AP::PlainNasPrefix& plain, const char* indent) {
    NASHelperS1AP::IdentityRequestInformationElementsParse id{};
    if (!NASHelperS1AP::tryParseIdentityRequestInformationElements(plain.information_elements,
                                                                 plain.information_element_octet_count, id) ||
        !id.ok) {
        os << indent << "identity_request_body: parse failed (missing mandatory identity_type+spare octet)\n";
        return;
    }
    os << indent << "identity_request_body (TS 24.301 table 8.2.18.1):\n";
    os << indent << "  identity_type+spare_octet=0x" << std::hex << std::setw(2) << std::setfill('0')
       << static_cast<unsigned>(id.identity_type_and_spare_octet) << std::dec
       << " (EPS_identity_type bits 1-4=0x" << std::hex
       << static_cast<unsigned>(
              NASHelperS1AP::identityTypeFromIdentityRequestOctet(id.identity_type_and_spare_octet))
       << ", spare bits 5-8=0x"
       << static_cast<unsigned>(
              NASHelperS1AP::identityRequestSpareHalfOctetHighNibble(id.identity_type_and_spare_octet))
       << std::dec << ")\n";
    if (id.unparsed_octet_count > 0U && id.unparsed_begin != nullptr) {
        os << indent << "  unparsed_tail_octets=" << id.unparsed_octet_count << " ";
        printHexPrefix(os, id.unparsed_begin, id.unparsed_octet_count, 24);
        os << '\n';
    }
}

void printEpsIdentityResponseBody(std::ostream& os, const NASHelperS1AP::PlainNasPrefix& plain, const char* indent) {
    NASHelperS1AP::IdentityResponseInformationElementsParse idr{};
    if (!NASHelperS1AP::tryParseIdentityResponseInformationElements(plain.information_elements,
                                                                    plain.information_element_octet_count, idr) ||
        !idr.ok) {
        os << indent << "identity_response_body: parse failed (mandatory mobile identity LV; table 8.2.19.1 expects "
              "total 4-10 octets)\n";
        return;
    }
    os << indent << "identity_response_body (TS 24.301 table 8.2.19.1):\n";
    os << indent << "  mobile_identity LV value_len=" << idr.mobile_identity_value_octet_count << " preview ";
    printHexPrefix(os, idr.mobile_identity_value, idr.mobile_identity_value_octet_count, 24);
    os << '\n';
    {
        const std::string emiIndent = std::string(indent) + "  ";
        NASHelperS1AP::printEpsMobileIdentityValueBreakdown(os, idr.mobile_identity_value,
                                                            idr.mobile_identity_value_octet_count, emiIndent.c_str());
    }
    os << indent << "  mandatory_IE_octets=" << idr.mandatory_total_octets << '\n';
    if (idr.unparsed_octet_count > 0U && idr.unparsed_begin != nullptr) {
        os << indent << "  unparsed_tail_octets=" << idr.unparsed_octet_count << " ";
        printHexPrefix(os, idr.unparsed_begin, idr.unparsed_octet_count, 24);
        os << '\n';
    }
}

void printEpsSecurityModeCommandBody(std::ostream& os, const NASHelperS1AP::PlainNasPrefix& plain, const char* indent) {
    NASHelperS1AP::SecurityModeCommandInformationElementsParse smc{};
    if (!NASHelperS1AP::tryParseSecurityModeCommandInformationElements(plain.information_elements,
                                                                      plain.information_element_octet_count, smc) ||
        !smc.ok) {
        os << indent << "security_mode_command_body: parse failed (mandatory: NAS security algorithms, NAS KSI+spare, "
              "replayed UE security capabilities LV total 3-6 octets per table 8.2.20.1)\n";
        return;
    }
    const auto& m = smc.mandatory;
    os << indent << "security_mode_command_body (TS 24.301 table 8.2.20.1):\n";
    os << indent << "  selected_NAS_security_algorithms=0x" << std::hex << std::setw(2) << std::setfill('0')
       << static_cast<unsigned>(m.selected_nas_security_algorithms_octet) << std::dec
       << " ciphering(upper nibble)=0x" << std::hex
       << static_cast<unsigned>(
              NASHelperS1AP::nasSecurityAlgorithmsCipheringNibble(m.selected_nas_security_algorithms_octet))
       << " integrity(lower nibble)=0x"
       << static_cast<unsigned>(
              NASHelperS1AP::nasSecurityAlgorithmsIntegrityNibble(m.selected_nas_security_algorithms_octet))
       << std::dec << '\n';
    os << indent << "  NAS_key_set_identifier+spare_octet=0x" << std::hex << std::setw(2) << std::setfill('0')
       << static_cast<unsigned>(m.nas_key_set_identifier_and_spare_octet) << std::dec
       << " (NAS KSI bits 7-5=0x" << std::hex
       << static_cast<unsigned>(
              NASHelperS1AP::nasKeySetIdentifierFromSecurityModeCommandOctet(m.nas_key_set_identifier_and_spare_octet))
       << ", spare bits 4-1=0x"
       << static_cast<unsigned>(
              NASHelperS1AP::securityModeCommandSpareHalfOctetLowNibble(m.nas_key_set_identifier_and_spare_octet))
       << ", TSC bit 8="
       << (NASHelperS1AP::securityModeCommandTypeOfSecurityContextFlag(m.nas_key_set_identifier_and_spare_octet)
               ? "1"
               : "0")
       << std::dec << ")\n";
    os << indent << "  replayed_UE_security_capabilities LV value_len="
       << m.replayed_ue_security_capabilities_value_octet_count << " value ";
    printHexPrefix(os, m.replayed_ue_security_capabilities_value,
                   m.replayed_ue_security_capabilities_value_octet_count, 24);
    os << '\n';
    os << indent << "  mandatory_IE_octets=" << m.mandatory_total_octets << '\n';
    if (!smc.optionals.empty()) {
        os << indent << "  optional_IEs (" << smc.optionals.size() << "):\n";
        for (std::size_t i = 0; i < smc.optionals.size(); ++i) {
            const auto& o = smc.optionals[i];
            os << indent << "    [" << i << "] ";
            switch (o.encoding) {
                case NASHelperS1AP::SecurityModeCommandOptionalInformationElement::Encoding::Tlv:
                    os << "TLV IEI=0x" << std::hex << std::setw(2) << std::setfill('0')
                       << static_cast<unsigned>(o.iei) << std::dec << " value_len=" << o.value.size() << " value ";
                    printHexPrefix(os, o.value.data(), o.value.size(), 16);
                    os << '\n';
                    break;
                case NASHelperS1AP::SecurityModeCommandOptionalInformationElement::Encoding::TvFixed:
                    os << "TV IEI=0x" << std::hex << std::setw(2) << std::setfill('0')
                       << static_cast<unsigned>(o.iei) << std::dec << " value ";
                    printHexPrefix(os, o.value.data(), o.value.size(), 16);
                    os << '\n';
                    break;
                case NASHelperS1AP::SecurityModeCommandOptionalInformationElement::Encoding::TvHalfOctetIei:
                    os << "TV(type 1) octet=0x" << std::hex << std::setw(2) << std::setfill('0')
                       << static_cast<unsigned>(o.tv_half_octet) << std::dec << " (IEI high nibble 0x" << std::hex
                       << static_cast<unsigned>(o.iei) << std::dec << ")\n";
                    break;
            }
        }
    }
    if (smc.unparsed_octet_count > 0U && smc.unparsed_begin != nullptr) {
        os << indent << "  unparsed_tail_octets=" << smc.unparsed_octet_count << " ";
        printHexPrefix(os, smc.unparsed_begin, smc.unparsed_octet_count, 24);
        os << '\n';
    }
}

void printEpsSecurityModeCompleteBody(std::ostream& os, const NASHelperS1AP::PlainNasPrefix& plain, const char* indent) {
    NASHelperS1AP::SecurityModeCompleteInformationElementsParse sm{};
    if (!NASHelperS1AP::tryParseSecurityModeCompleteInformationElements(plain.information_elements,
                                                                      plain.information_element_octet_count, sm) ||
        !sm.ok) {
        os << indent << "security_mode_complete_body: parse failed (invalid information element pointer)\n";
        return;
    }
    os << indent << "security_mode_complete_body (TS 24.301 table 8.2.21.1):\n";
    if (!sm.optionals.empty()) {
        os << indent << "  optional_IEs (" << sm.optionals.size() << "):\n";
        for (std::size_t i = 0; i < sm.optionals.size(); ++i) {
            const auto& o = sm.optionals[i];
            os << indent << "    [" << i << "] ";
            if (o.encoding == NASHelperS1AP::SecurityModeCompleteOptionalInformationElement::Encoding::TlvE) {
                os << "TLV-E IEI=0x" << std::hex << std::setw(2) << std::setfill('0') << static_cast<unsigned>(o.iei)
                   << std::dec << " value_len=" << o.value.size() << " value ";
                printHexPrefix(os, o.value.data(), o.value.size(), 16);
                os << '\n';
                if (o.iei == 0x79U) {
                    printNestedS1apNasPduFromContainerValue(os, o.value.data(), o.value.size(), indent,
                                                            "Replayed_NAS_message_container IEI 0x79 (9.9.3.51)");
                }
            } else {
                os << "TLV IEI=0x" << std::hex << std::setw(2) << std::setfill('0') << static_cast<unsigned>(o.iei)
                   << std::dec << " value_len=" << o.value.size() << " value ";
                printHexPrefix(os, o.value.data(), o.value.size(), 16);
                os << '\n';
                if (o.iei == 0x23U && !o.value.empty()) {
                    const std::string emiIndent = std::string(indent) + "      ";
                    NASHelperS1AP::printEpsMobileIdentityValueBreakdown(os, o.value.data(), o.value.size(),
                                                                        emiIndent.c_str());
                }
            }
        }
    } else {
        os << indent << "  optional_IEs: none\n";
    }
    if (sm.unparsed_octet_count > 0U && sm.unparsed_begin != nullptr) {
        os << indent << "  unparsed_tail_octets=" << sm.unparsed_octet_count << " ";
        printHexPrefix(os, sm.unparsed_begin, sm.unparsed_octet_count, 24);
        os << '\n';
    }
}

void printEpsServiceAcceptBody(std::ostream& os, const NASHelperS1AP::PlainNasPrefix& plain, const char* indent) {
    NASHelperS1AP::ServiceAcceptInformationElementsParse sa{};
    if (!NASHelperS1AP::tryParseServiceAcceptInformationElements(plain.information_elements,
                                                               plain.information_element_octet_count, sa) ||
        !sa.ok) {
        os << indent << "service_accept_body: parse failed (invalid information element pointer)\n";
        return;
    }
    os << indent << "service_accept_body (TS 24.301 table 8.2.34.1):\n";
    os << indent << "  mandatory_IE_octets=0 (optional TLVs only)\n";
    if (!sa.optionals.empty()) {
        os << indent << "  optional_IEs (" << sa.optionals.size() << "):\n";
        for (std::size_t i = 0; i < sa.optionals.size(); ++i) {
            const auto& o = sa.optionals[i];
            os << indent << "    [" << i << "] TLV IEI=0x" << std::hex << std::setw(2) << std::setfill('0')
               << static_cast<unsigned>(o.iei) << std::dec << " value_len=" << o.value.size() << " value ";
            printHexPrefix(os, o.value.data(), o.value.size(), 16);
            os << '\n';
        }
    } else {
        os << indent << "  optional_IEs: none\n";
    }
    if (sa.unparsed_octet_count > 0U && sa.unparsed_begin != nullptr) {
        os << indent << "  unparsed_tail_octets=" << sa.unparsed_octet_count << " ";
        printHexPrefix(os, sa.unparsed_begin, sa.unparsed_octet_count, 24);
        os << '\n';
    }
}

void printEpsTrackingAreaUpdateRequestBody(std::ostream& os, const NASHelperS1AP::PlainNasPrefix& plain, const char* indent) {
    NASHelperS1AP::TrackingAreaUpdateRequestInformationElementsParse tau{};
    if (!NASHelperS1AP::tryParseTrackingAreaUpdateRequestInformationElements(plain.information_elements,
                                                                           plain.information_element_octet_count,
                                                                           tau) ||
        !tau.ok) {
        os << indent << "tracking_area_update_request_body: parse failed (mandatory: EPS update type+NAS KSI octet, "
              "Old GUTI EPS mobile identity LV total 12 octets per table 8.2.12.1)\n";
        return;
    }
    const auto& m = tau.mandatory;
    os << indent << "tracking_area_update_request_body (TS 24.301 table 8.2.12.1):\n";
    os << indent << "  EPS_update_type+NAS_key_set_identifier_octet=0x" << std::hex << std::setw(2) << std::setfill('0')
       << static_cast<unsigned>(m.eps_update_type_and_nas_key_set_identifier_octet) << std::dec
       << " (EPS update type bits 3-1=0x" << std::hex
       << static_cast<unsigned>(NASHelperS1AP::epsUpdateTypeFromTrackingAreaUpdateRequestOctet(
              m.eps_update_type_and_nas_key_set_identifier_octet))
       << ", NAS KSI bits 7-5=0x"
       << static_cast<unsigned>(NASHelperS1AP::nasKeySetIdentifierFromTrackingAreaUpdateRequestOctet(
              m.eps_update_type_and_nas_key_set_identifier_octet))
       << ", TSC bit 8="
       << (NASHelperS1AP::trackingAreaUpdateRequestTypeOfSecurityContextFlag(
               m.eps_update_type_and_nas_key_set_identifier_octet)
               ? "1"
               : "0")
       << std::dec << ")\n";
    os << indent << "  Old_GUTI EPS_mobile_identity LV value_len=" << m.old_guti_eps_mobile_identity_value_octet_count
       << " preview ";
    printHexPrefix(os, m.old_guti_eps_mobile_identity_value, m.old_guti_eps_mobile_identity_value_octet_count, 24);
    os << '\n';
    {
        const std::string emiIndent = std::string(indent) + "  ";
        NASHelperS1AP::printEpsMobileIdentityValueBreakdown(os, m.old_guti_eps_mobile_identity_value,
                                                            m.old_guti_eps_mobile_identity_value_octet_count,
                                                            emiIndent.c_str());
    }
    os << indent << "  mandatory_IE_octets=" << m.mandatory_total_octets << '\n';
    if (!tau.optionals.empty()) {
        os << indent << "  optional_IEs (" << tau.optionals.size() << "):\n";
        for (std::size_t i = 0; i < tau.optionals.size(); ++i) {
            const auto& o = tau.optionals[i];
            os << indent << "    [" << i << "] ";
            switch (o.encoding) {
                case NASHelperS1AP::TrackingAreaUpdateRequestOptionalInformationElement::Encoding::Tlv:
                    os << "TLV IEI=0x" << std::hex << std::setw(2) << std::setfill('0')
                       << static_cast<unsigned>(o.iei) << std::dec << " value_len=" << o.value.size() << " value ";
                    printHexPrefix(os, o.value.data(), o.value.size(), 16);
                    os << '\n';
                    if (o.iei == 0x50U) {
                        const std::string emiIndent = std::string(indent) + "      ";
                        NASHelperS1AP::printEpsMobileIdentityValueBreakdown(os, o.value.data(), o.value.size(),
                                                                          emiIndent.c_str());
                    }
                    break;
                case NASHelperS1AP::TrackingAreaUpdateRequestOptionalInformationElement::Encoding::TvFixed:
                    os << "TV IEI=0x" << std::hex << std::setw(2) << std::setfill('0')
                       << static_cast<unsigned>(o.iei) << std::dec << " value ";
                    printHexPrefix(os, o.value.data(), o.value.size(), 12);
                    os << '\n';
                    break;
                case NASHelperS1AP::TrackingAreaUpdateRequestOptionalInformationElement::Encoding::TvHalfOctetIei:
                    os << "TV(type 1) octet=0x" << std::hex << std::setw(2) << std::setfill('0')
                       << static_cast<unsigned>(o.tv_half_octet) << std::dec << " (IEI high nibble 0x" << std::hex
                       << static_cast<unsigned>(o.iei) << std::dec << ")\n";
                    break;
            }
        }
    }
    if (tau.unparsed_octet_count > 0U && tau.unparsed_begin != nullptr) {
        os << indent << "  unparsed_tail_octets=" << tau.unparsed_octet_count << " ";
        printHexPrefix(os, tau.unparsed_begin, tau.unparsed_octet_count, 24);
        os << '\n';
    }
}

void printEpsTrackingAreaUpdateAcceptBody(std::ostream& os, const NASHelperS1AP::PlainNasPrefix& plain, const char* indent) {
    NASHelperS1AP::TrackingAreaUpdateAcceptInformationElementsParse tau{};
    if (!NASHelperS1AP::tryParseTrackingAreaUpdateAcceptInformationElements(plain.information_elements,
                                                                            plain.information_element_octet_count,
                                                                            tau) ||
        !tau.ok) {
        os << indent << "tracking_area_update_accept_body: parse failed (mandatory: EPS update result+spare octet per "
              "table 8.2.13.1)\n";
        return;
    }
    const auto& m = tau.mandatory;
    os << indent << "tracking_area_update_accept_body (TS 24.301 table 8.2.13.1):\n";
    os << indent << "  EPS_update_result+spare_octet=0x" << std::hex << std::setw(2) << std::setfill('0')
       << static_cast<unsigned>(m.eps_update_result_and_spare_octet) << std::dec << " (EPS update result 9.9.3.13 bits "
                                                                                   "4-1=0x"
       << std::hex
       << static_cast<unsigned>(
              NASHelperS1AP::epsUpdateResultFromTrackingAreaUpdateAcceptOctet(m.eps_update_result_and_spare_octet))
       << ", spare 9.9.2.9 bits 8-5=0x"
       << static_cast<unsigned>(
              NASHelperS1AP::trackingAreaUpdateAcceptSpareHalfOctetHighNibble(m.eps_update_result_and_spare_octet))
       << std::dec << ")\n";
    os << indent << "  mandatory_IE_octets=" << m.mandatory_total_octets << '\n';
    if (!tau.optionals.empty()) {
        os << indent << "  optional_IEs (" << tau.optionals.size() << "):\n";
        for (std::size_t i = 0; i < tau.optionals.size(); ++i) {
            const auto& o = tau.optionals[i];
            os << indent << "    [" << i << "] ";
            switch (o.encoding) {
                case NASHelperS1AP::TrackingAreaUpdateAcceptOptionalInformationElement::Encoding::Tlv:
                    os << "TLV IEI=0x" << std::hex << std::setw(2) << std::setfill('0')
                       << static_cast<unsigned>(o.iei) << std::dec << " value_len=" << o.value.size() << " value ";
                    printHexPrefix(os, o.value.data(), o.value.size(), 16);
                    os << '\n';
                    if (o.iei == 0x50U) {
                        const std::string emiIndent = std::string(indent) + "      ";
                        NASHelperS1AP::printEpsMobileIdentityValueBreakdown(os, o.value.data(), o.value.size(),
                                                                          emiIndent.c_str());
                    }
                    break;
                case NASHelperS1AP::TrackingAreaUpdateAcceptOptionalInformationElement::Encoding::TlvE:
                    os << "TLV-E IEI=0x" << std::hex << std::setw(2) << std::setfill('0')
                       << static_cast<unsigned>(o.iei) << std::dec << " value_len=" << o.value.size() << " value ";
                    printHexPrefix(os, o.value.data(), o.value.size(), 16);
                    os << '\n';
                    break;
                case NASHelperS1AP::TrackingAreaUpdateAcceptOptionalInformationElement::Encoding::TvFixed:
                    os << "TV IEI=0x" << std::hex << std::setw(2) << std::setfill('0')
                       << static_cast<unsigned>(o.iei) << std::dec << " value ";
                    printHexPrefix(os, o.value.data(), o.value.size(), 12);
                    os << '\n';
                    break;
                case NASHelperS1AP::TrackingAreaUpdateAcceptOptionalInformationElement::Encoding::TvHalfOctetIei:
                    os << "TV(type 1) octet=0x" << std::hex << std::setw(2) << std::setfill('0')
                       << static_cast<unsigned>(o.tv_half_octet) << std::dec << " (IEI high nibble 0x" << std::hex
                       << static_cast<unsigned>(o.iei) << std::dec << ")\n";
                    break;
            }
        }
    }
    if (tau.unparsed_octet_count > 0U && tau.unparsed_begin != nullptr) {
        os << indent << "  unparsed_tail_octets=" << tau.unparsed_octet_count << " ";
        printHexPrefix(os, tau.unparsed_begin, tau.unparsed_octet_count, 24);
        os << '\n';
    }
}

void printEpsGutiReallocationCommandBody(std::ostream& os, const NASHelperS1AP::PlainNasPrefix& plain, const char* indent) {
    NASHelperS1AP::GutiReallocationCommandInformationElementsParse gr{};
    if (!NASHelperS1AP::tryParseGutiReallocationCommandInformationElements(plain.information_elements,
                                                                          plain.information_element_octet_count, gr) ||
        !gr.ok) {
        os << indent << "guti_reallocation_command_body: parse failed (mandatory GUTI LV must be 12 octets per table "
              "8.2.16.1)\n";
        return;
    }
    const auto& m = gr.mandatory;
    os << indent << "guti_reallocation_command_body (TS 24.301 table 8.2.16.1):\n";
    os << indent << "  GUTI EPS_mobile_identity LV value_len=" << m.guti_eps_mobile_identity_value_octet_count
       << " preview ";
    printHexPrefix(os, m.guti_eps_mobile_identity_value, m.guti_eps_mobile_identity_value_octet_count, 24);
    os << '\n';
    {
        const std::string emiIndent = std::string(indent) + "  ";
        NASHelperS1AP::printEpsMobileIdentityValueBreakdown(os, m.guti_eps_mobile_identity_value,
                                                            m.guti_eps_mobile_identity_value_octet_count,
                                                            emiIndent.c_str());
    }
    os << indent << "  mandatory_IE_octets=" << m.mandatory_total_octets << '\n';
    if (!gr.optionals.empty()) {
        os << indent << "  optional_IEs (" << gr.optionals.size() << "):\n";
        for (std::size_t i = 0; i < gr.optionals.size(); ++i) {
            const auto& o = gr.optionals[i];
            os << indent << "    [" << i << "] ";
            switch (o.encoding) {
                case NASHelperS1AP::GutiReallocationCommandOptionalInformationElement::Encoding::Tlv:
                    os << "TLV IEI=0x" << std::hex << std::setw(2) << std::setfill('0')
                       << static_cast<unsigned>(o.iei) << std::dec << " value_len=" << o.value.size() << " value ";
                    printHexPrefix(os, o.value.data(), o.value.size(), 16);
                    os << '\n';
                    break;
                case NASHelperS1AP::GutiReallocationCommandOptionalInformationElement::Encoding::TvHalfOctetIei:
                    os << "TV(type 1) octet=0x" << std::hex << std::setw(2) << std::setfill('0')
                       << static_cast<unsigned>(o.tv_half_octet) << std::dec << " (IEI high nibble 0x" << std::hex
                       << static_cast<unsigned>(o.iei) << std::dec << ")\n";
                    break;
            }
        }
    }
    if (gr.unparsed_octet_count > 0U && gr.unparsed_begin != nullptr) {
        os << indent << "  unparsed_tail_octets=" << gr.unparsed_octet_count << " ";
        printHexPrefix(os, gr.unparsed_begin, gr.unparsed_octet_count, 24);
        os << '\n';
    }
}

void tryParseOneLineS1ap(std::ostream& os,
                         unsigned lineNo,
                         const std::vector<std::uint8_t>& bytes,
                         NASHelperS1AP& s1ap,
                         const char* passTitle) {
    os << "--- line " << lineNo << " (" << bytes.size() << " octets)";
    if (passTitle != nullptr && passTitle[0] != '\0') {
        os << " — " << passTitle;
    }
    os << " ---\n";
    if (bytes.empty()) {
        os << "  (empty)\n";
        return;
    }

    NASHelperS1AP::PlainNasPrefix plain{};
    if (NASHelperS1AP::tryParsePlainNasPrefix(bytes.data(), bytes.size(), plain)) {
        os << "  plain NAS message (TS 24.301 item 1; EPS / S1AP-carrying NAS)\n";
        printPlainNasBreakdownS1ap(os, plain, "    ");
        return;
    }

    NASHelperS1AP::SecurityProtectedNasEnvelope sec{};
    if (s1ap.tryParseSecurityProtectedNasEnvelope(bytes.data(), bytes.size(), sec)) {
        os << "  security-protected NAS message (TS 24.301 item 2; EPS / S1AP-carrying NAS)\n";
        printSecurityProtectedNasEnvelopeBreakdownS1ap(os, sec, "    ", false);
        tryPrintInnerPlainAfterSecurityEnvelopeS1ap(os, sec, "  ");
        return;
    }

    os << "  no matching plain or security-protected layout (see NASHelperS1AP rules)\n";
    os << "    first octets: ";
    printHexPrefix(os, bytes.data(), bytes.size(), 24);
    os << '\n';
}

void tryParseOneLine(std::ostream& os,
                     unsigned lineNo,
                     const std::vector<std::uint8_t>& bytes,
                     NASHelperNGAP& ngap,
                     const char* passTitle) {
    os << "--- line " << lineNo << " (" << bytes.size() << " octets)";
    if (passTitle != nullptr && passTitle[0] != '\0') {
        os << " — " << passTitle;
    }
    os << " ---\n";
    if (bytes.empty()) {
        os << "  (empty)\n";
        return;
    }

    NASHelperNGAP::PlainNasPrefix plain{};
    if (NASHelperNGAP::tryParsePlainNasPrefix(bytes.data(), bytes.size(), plain)) {
        os << "  plain NAS prefix\n";
        printPlainNasBreakdown(os, plain, "    ");
        return;
    }

    NASHelperNGAP::SecurityProtectedNasEnvelope sec{};
    if (ngap.tryParseSecurityProtectedNasEnvelope(bytes.data(), bytes.size(), sec)) {
        os << "  security-protected NAS envelope\n";
        printSecurityProtectedNasEnvelopeBreakdown(os, sec, "    ", false);
        tryPrintInnerPlainAfterSecurityEnvelope(os, sec, "  ");
        return;
    }

    os << "  no matching plain or security-protected layout (see NASHelperNGAP rules)\n";
    os << "    first octets: ";
    printHexPrefix(os, bytes.data(), bytes.size(), 24);
    os << '\n';
}

constexpr const char kNasMessageVisualSeparator[] =
    "\n\n════════════════════════════════════════════════════════════════════════════════\n\n";

class NullStreambuf final : public std::streambuf {
protected:
    int overflow(int c) override {
        return c != EOF ? c : 0;
    }
};

struct MainCliOptions {
    std::filesystem::path input_path;
    bool benchmark{false};
    std::uint64_t benchmark_iterations{10'000};
    bool summary_identities{false};
    NasWireStack wire_stack{NasWireStack::Ngap};
};

void printUsage(std::ostream& os, const char* prog) {
    os << "usage: " << prog << " [options] [hex_input.txt]\n"
       << "  With no file argument, reads nas_ngap.txt next to the executable.\n"
       << "options:\n"
       << "  --ngap                       5GS NAS for NGAP (TS 24.501); default\n"
       << "  --s1ap                       EPS NAS for S1AP (TS 24.301)\n"
       << "  --benchmark, -b              Run performance benchmark (no NAS trace output)\n"
       << "  --benchmark-iterations N     Iterations for --benchmark (default 10000)\n"
       << "  --summary-identities         Print only mobile identity fields (kind + full value hex)\n"
       << "  --help, -h                   Show this help\n";
}

bool parseU64Decimal(const char* s, std::uint64_t& out) {
    if (s == nullptr || s[0] == '\0') {
        return false;
    }
    std::uint64_t v = 0;
    for (const char* p = s; *p != '\0'; ++p) {
        const unsigned char ch = static_cast<unsigned char>(*p);
        if (ch < '0' || ch > '9') {
            return false;
        }
        const unsigned dig = static_cast<unsigned>(ch - '0');
        if (v > (std::numeric_limits<std::uint64_t>::max() - dig) / 10ULL) {
            return false;
        }
        v = v * 10ULL + dig;
    }
    out = v;
    return true;
}

bool parseCli(int argc, char* argv[], MainCliOptions& opts, std::string& error) {
    opts = MainCliOptions{};
    bool have_path = false;
    bool saw_ngap = false;
    bool saw_s1ap = false;
    for (int i = 1; i < argc; ++i) {
        const char* a = argv[i];
        if (a[0] == '\0') {
            continue;
        }
        if (std::strcmp(a, "--help") == 0 || std::strcmp(a, "-h") == 0) {
            return false;  // signal: print help
        }
        if (std::strcmp(a, "--ngap") == 0) {
            saw_ngap = true;
            opts.wire_stack = NasWireStack::Ngap;
            continue;
        }
        if (std::strcmp(a, "--s1ap") == 0) {
            saw_s1ap = true;
            opts.wire_stack = NasWireStack::S1ap;
            continue;
        }
        if (std::strcmp(a, "--summary-identities") == 0) {
            opts.summary_identities = true;
            continue;
        }
        if (std::strcmp(a, "--benchmark") == 0 || std::strcmp(a, "-b") == 0) {
            opts.benchmark = true;
            continue;
        }
        if (std::strcmp(a, "--benchmark-iterations") == 0) {
            if (i + 1 >= argc) {
                error = "--benchmark-iterations requires a number";
                return false;
            }
            if (!parseU64Decimal(argv[++i], opts.benchmark_iterations) || opts.benchmark_iterations == 0) {
                error = "invalid --benchmark-iterations value";
                return false;
            }
            continue;
        }
        {
            const char prefix[] = "--benchmark-iterations=";
            const std::size_t plen = sizeof(prefix) - 1U;
            if (std::strncmp(a, prefix, plen) == 0) {
                if (!parseU64Decimal(a + plen, opts.benchmark_iterations) || opts.benchmark_iterations == 0) {
                    error = "invalid --benchmark-iterations= value";
                    return false;
                }
                continue;
            }
        }
        if (a[0] == '-') {
            std::ostringstream oss;
            oss << "unknown option: " << a;
            error = oss.str();
            return false;
        }
        opts.input_path = a;
        have_path = true;
    }
    if (saw_ngap && saw_s1ap) {
        error = "use only one of --ngap and --s1ap";
        return false;
    }
    if (!have_path) {
        opts.input_path.clear();
    }
    if (opts.benchmark && opts.summary_identities) {
        error = "use only one of --benchmark and --summary-identities";
        return false;
    }
    return true;
}

/// Same work as the normal per-line loop, without writing to @p os (use a null stream for benchmarking).
void processNasHexLinePipeline(std::ostream& os,
                               unsigned lineNo,
                               const std::vector<std::uint8_t>& bytes,
                               NASHelperNGAP& ngap) {
    tryParseOneLine(os, lineNo, bytes, ngap, "original");

    std::vector<std::uint8_t> rewritten = bytes;
    NASHelperNGAP::NasIdentifierRewriteOptions rewriteOpts{};
    const std::size_t overwrittenOctets =
        NASHelperNGAP::rewriteKnownMobileIdentifiers(rewritten, ngap, rewriteOpts);

    NASHelperNGAP ngapRewrite;
    tryParseOneLine(os, lineNo, rewritten, ngapRewrite, "after identifier rewrite");
    os << "  rewrite_summary: " << overwrittenOctets << " octet(s) filled with 0x" << std::hex << std::setw(2)
       << std::setfill('0') << static_cast<unsigned>(rewriteOpts.fill_byte) << std::dec
       << " in known identity fields\n";

    ngap.processNasOctetStream(bytes.data(), bytes.size(), NasSecurityContextNullEncryptionIndicator::CipheringDisabled);
}

void processNasHexLinePipelineS1ap(std::ostream& os,
                                   unsigned lineNo,
                                   const std::vector<std::uint8_t>& bytes,
                                   NASHelperS1AP& s1ap) {
    tryParseOneLineS1ap(os, lineNo, bytes, s1ap, "original");

    std::vector<std::uint8_t> rewritten = bytes;
    NASHelperS1AP::NasIdentifierRewriteOptions rewriteOpts{};
    const std::size_t overwrittenOctets =
        NASHelperS1AP::rewriteKnownMobileIdentifiers(rewritten, s1ap, rewriteOpts);

    NASHelperS1AP s1apRewrite;
    tryParseOneLineS1ap(os, lineNo, rewritten, s1apRewrite, "after identifier rewrite");
    os << "  rewrite_summary: " << overwrittenOctets << " octet(s) filled with 0x" << std::hex << std::setw(2)
       << std::setfill('0') << static_cast<unsigned>(rewriteOpts.fill_byte) << std::dec
       << " in known identity fields\n";

    s1ap.processNasOctetStream(bytes.data(), bytes.size(), NasSecurityContextNullEncryptionIndicator::CipheringDisabled);
}

void processSummaryIdentitiesLineNgap(std::ostream& os,
                                      unsigned lineNo,
                                      const std::vector<std::uint8_t>& bytes,
                                      NASHelperNGAP& ngap) {
    os << "--- line " << lineNo << " (" << bytes.size() << " octets) — summary-identities ---\n";
    if (bytes.empty()) {
        os << "  (empty)\n";
        return;
    }

    auto printRows = [&os](const std::vector<NASHelperNGAP::MobileIdentitySummaryEntry>& rows) {
        if (rows.empty()) {
            os << "  (no known mobile identities)\n";
            return;
        }
        for (const auto& e : rows) {
            os << "  [" << e.layer << "] " << e.field << " — " << e.kind << " — ";
            printHexFull(os, e.value.data(), e.value.size());
            os << '\n';
        }
    };

    NASHelperNGAP::PlainNasPrefix plain{};
    if (NASHelperNGAP::tryParsePlainNasPrefix(bytes.data(), bytes.size(), plain)) {
        printRows(NASHelperNGAP::collectMobileIdentitySummaries(plain, "plain NAS"));
        ngap.processNasOctetStream(bytes.data(), bytes.size(), NasSecurityContextNullEncryptionIndicator::CipheringDisabled);
        return;
    }

    NASHelperNGAP::SecurityProtectedNasEnvelope sec{};
    if (ngap.tryParseSecurityProtectedNasEnvelope(bytes.data(), bytes.size(), sec)) {
        NASHelperNGAP::PlainNasPrefix inner{};
        if (NASHelperNGAP::tryParsePlainNasPrefix(sec.inner_nas_octets, sec.inner_nas_octet_count, inner, true)) {
            printRows(NASHelperNGAP::collectMobileIdentitySummaries(inner, "inner plain NAS"));
        } else {
            os << "  (security-protected outer; inner not plain-decodable — no identity summary)\n";
        }
        ngap.processNasOctetStream(bytes.data(), bytes.size(), NasSecurityContextNullEncryptionIndicator::CipheringDisabled);
        return;
    }

    NASHelperNGAP emptyTop{};
    if (emptyTop.tryParseSecurityProtectedNasEnvelope(bytes.data(), bytes.size(), sec)) {
        NASHelperNGAP::PlainNasPrefix inner{};
        if (NASHelperNGAP::tryParsePlainNasPrefix(sec.inner_nas_octets, sec.inner_nas_octet_count, inner, true)) {
            printRows(NASHelperNGAP::collectMobileIdentitySummaries(inner, "inner plain NAS"));
        } else {
            os << "  (security-protected outer; inner not plain-decodable — no identity summary)\n";
        }
        ngap.processNasOctetStream(bytes.data(), bytes.size(), NasSecurityContextNullEncryptionIndicator::CipheringDisabled);
        return;
    }

    os << "  (no recognized NGAP/5GS NAS layout — no identity summary)\n";
    ngap.processNasOctetStream(bytes.data(), bytes.size(), NasSecurityContextNullEncryptionIndicator::CipheringDisabled);
}

void processSummaryIdentitiesLineS1ap(std::ostream& os,
                                      unsigned lineNo,
                                      const std::vector<std::uint8_t>& bytes,
                                      NASHelperS1AP& s1ap) {
    os << "--- line " << lineNo << " (" << bytes.size() << " octets) — summary-identities ---\n";
    if (bytes.empty()) {
        os << "  (empty)\n";
        return;
    }

    auto printRows = [&os](const std::vector<NASHelperS1AP::MobileIdentitySummaryEntry>& rows) {
        if (rows.empty()) {
            os << "  (no known mobile identities)\n";
            return;
        }
        for (const auto& e : rows) {
            os << "  [" << e.layer << "] " << e.field << " — " << e.kind << " — ";
            printHexFull(os, e.value.data(), e.value.size());
            os << '\n';
        }
    };

    NASHelperS1AP::PlainNasPrefix plain{};
    if (NASHelperS1AP::tryParsePlainNasPrefix(bytes.data(), bytes.size(), plain)) {
        printRows(NASHelperS1AP::collectMobileIdentitySummaries(plain, "plain NAS"));
        s1ap.processNasOctetStream(bytes.data(), bytes.size(), NasSecurityContextNullEncryptionIndicator::CipheringDisabled);
        return;
    }

    NASHelperS1AP::SecurityProtectedNasEnvelope sec{};
    if (s1ap.tryParseSecurityProtectedNasEnvelope(bytes.data(), bytes.size(), sec)) {
        NASHelperS1AP::PlainNasPrefix inner{};
        if (NASHelperS1AP::tryParsePlainNasPrefix(sec.inner_nas_octets, sec.inner_nas_octet_count, inner, true)) {
            printRows(NASHelperS1AP::collectMobileIdentitySummaries(inner, "inner plain NAS"));
        } else {
            os << "  (security-protected outer; inner not plain-decodable — no identity summary)\n";
        }
        s1ap.processNasOctetStream(bytes.data(), bytes.size(), NasSecurityContextNullEncryptionIndicator::CipheringDisabled);
        return;
    }

    NASHelperS1AP emptyTop{};
    if (emptyTop.tryParseSecurityProtectedNasEnvelope(bytes.data(), bytes.size(), sec)) {
        NASHelperS1AP::PlainNasPrefix inner{};
        if (NASHelperS1AP::tryParsePlainNasPrefix(sec.inner_nas_octets, sec.inner_nas_octet_count, inner, true)) {
            printRows(NASHelperS1AP::collectMobileIdentitySummaries(inner, "inner plain NAS"));
        } else {
            os << "  (security-protected outer; inner not plain-decodable — no identity summary)\n";
        }
        s1ap.processNasOctetStream(bytes.data(), bytes.size(), NasSecurityContextNullEncryptionIndicator::CipheringDisabled);
        return;
    }

    os << "  (no recognized S1AP/EPS NAS layout — no identity summary)\n";
    s1ap.processNasOctetStream(bytes.data(), bytes.size(), NasSecurityContextNullEncryptionIndicator::CipheringDisabled);
}

std::uint64_t totalOctetsInLines(const std::vector<std::vector<std::uint8_t>>& lines) {
    std::uint64_t n = 0;
    for (const auto& b : lines) {
        n += static_cast<std::uint64_t>(b.size());
    }
    return n;
}

int runBenchmark(const std::vector<std::vector<std::uint8_t>>& lines,
                 std::uint64_t iterations,
                 NasWireStack stack) {
    if (lines.empty()) {
        std::cerr << "benchmark: no non-empty hex lines to process\n";
        return EXIT_FAILURE;
    }

    NullStreambuf nullbuf;
    std::ostream devNull(&nullbuf);

    for (std::size_t w = 0; w < 2; ++w) {
        if (stack == NasWireStack::Ngap) {
            NASHelperNGAP ngapWarm;
            unsigned ln = 0;
            for (const auto& bytes : lines) {
                ++ln;
                processNasHexLinePipeline(devNull, ln, bytes, ngapWarm);
            }
        } else {
            NASHelperS1AP s1apWarm;
            unsigned ln = 0;
            for (const auto& bytes : lines) {
                ++ln;
                processNasHexLinePipelineS1ap(devNull, ln, bytes, s1apWarm);
            }
        }
        (void)w;
    }

    const auto t0 = std::chrono::steady_clock::now();
    for (std::uint64_t it = 0; it < iterations; ++it) {
        if (stack == NasWireStack::Ngap) {
            NASHelperNGAP ngap;
            unsigned lineNo = 0;
            for (const auto& bytes : lines) {
                ++lineNo;
                processNasHexLinePipeline(devNull, lineNo, bytes, ngap);
            }
        } else {
            NASHelperS1AP s1ap;
            unsigned lineNo = 0;
            for (const auto& bytes : lines) {
                ++lineNo;
                processNasHexLinePipelineS1ap(devNull, lineNo, bytes, s1ap);
            }
        }
    }
    const auto t1 = std::chrono::steady_clock::now();

    const auto elapsed = std::chrono::duration_cast<std::chrono::duration<double>>(t1 - t0).count();
    const std::uint64_t totalPasses = iterations * static_cast<std::uint64_t>(lines.size());
    const std::uint64_t octetsPerFullRun = totalOctetsInLines(lines);
    const double octetsTotal = static_cast<double>(octetsPerFullRun) * static_cast<double>(iterations);

    std::cout << std::fixed << std::setprecision(6);
    const char* stackLabel = stack == NasWireStack::Ngap ? "NGAP/5GS" : "S1AP/EPS";
    std::cout << "benchmark (" << stackLabel << "): iterations=" << iterations
              << " lines_per_iteration=" << lines.size() << " wall_s=" << elapsed
              << " passes/s=" << (elapsed > 0 ? static_cast<double>(totalPasses) / elapsed : 0) << "\n";
    std::cout << "benchmark (" << stackLabel << "): input_octets_per_iteration=" << octetsPerFullRun
              << " total_input_octets_processed=" << static_cast<std::uint64_t>(octetsTotal) << " MB/s="
              << (elapsed > 0 ? (octetsTotal / (1024.0 * 1024.0)) / elapsed : 0) << "\n";
    return EXIT_SUCCESS;
}

}  // namespace

int main(int argc, char* argv[]) {
    namespace fs = std::filesystem;

    MainCliOptions cli{};
    std::string cliErr;
    const bool cliOk = parseCli(argc, argv, cli, cliErr);
    if (!cliOk) {
        if (cliErr.empty()) {
            printUsage(std::cout, argc > 0 ? argv[0] : "nas_app");
            return EXIT_SUCCESS;
        }
        std::cerr << cliErr << '\n';
        printUsage(std::cerr, argc > 0 ? argv[0] : "nas_app");
        return EXIT_FAILURE;
    }

    fs::path inputPath = cli.input_path;
    if (inputPath.empty()) {
        inputPath = fs::absolute(fs::path(argv[0]).parent_path() / "nas_ngap.txt");
    }

    std::ifstream in(inputPath);
    if (!in) {
        std::cerr << "cannot open " << inputPath.string() << '\n';
        return EXIT_FAILURE;
    }

    if (cli.benchmark) {
        std::vector<std::vector<std::uint8_t>> captured;
        std::string line;
        unsigned lineNo = 0;
        while (std::getline(in, line)) {
            ++lineNo;
            if (trimAsciiWhitespace(line).empty()) {
                continue;
            }
            std::vector<std::uint8_t> bytes;
            std::string err;
            if (!decodeHexLine(line, bytes, err)) {
                std::cerr << "benchmark: line " << lineNo << " hex decode error: " << err << " (stop)\n";
                return EXIT_FAILURE;
            }
            captured.push_back(std::move(bytes));
        }
        return runBenchmark(captured, cli.benchmark_iterations, cli.wire_stack);
    }

    std::string line;
    unsigned lineNo = 0;
    bool printedAnyNasBlock = false;

    if (cli.wire_stack == NasWireStack::S1ap) {
        NASHelperS1AP s1ap;
        while (std::getline(in, line)) {
            ++lineNo;
            std::vector<std::uint8_t> bytes;
            std::string err;
            if (!decodeHexLine(line, bytes, err)) {
                std::cout << "--- line " << lineNo << " ERROR: " << err << " ---\n";
                continue;
            }
            if (trimAsciiWhitespace(line).empty()) {
                continue;
            }

            if (printedAnyNasBlock) {
                std::cout << kNasMessageVisualSeparator;
            }
            printedAnyNasBlock = true;

            if (cli.summary_identities) {
                processSummaryIdentitiesLineS1ap(std::cout, lineNo, bytes, s1ap);
            } else {
                processNasHexLinePipelineS1ap(std::cout, lineNo, bytes, s1ap);
            }
        }
        return EXIT_SUCCESS;
    }

    NASHelperNGAP ngap;
    while (std::getline(in, line)) {
        ++lineNo;
        std::vector<std::uint8_t> bytes;
        std::string err;
        if (!decodeHexLine(line, bytes, err)) {
            std::cout << "--- line " << lineNo << " ERROR: " << err << " ---\n";
            continue;
        }
        if (trimAsciiWhitespace(line).empty()) {
            continue;
        }

        if (printedAnyNasBlock) {
            std::cout << kNasMessageVisualSeparator;
        }
        printedAnyNasBlock = true;

        if (cli.summary_identities) {
            processSummaryIdentitiesLineNgap(std::cout, lineNo, bytes, ngap);
        } else {
            processNasHexLinePipeline(std::cout, lineNo, bytes, ngap);
        }
    }

    return EXIT_SUCCESS;
}
