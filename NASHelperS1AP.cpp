#include "NASHelperS1AP.hpp"

#include <algorithm>
#include <iomanip>
#include <ostream>
#include <string>

void NASHelperS1AP::applyCallerNullEncryptionHint(NasSecurityContextNullEncryptionIndicator hint) {
    if (hint != NasSecurityContextNullEncryptionIndicator::CipheringDisabled) {
        persisted_null_encryption_indicator_ = hint;
    }
}

void NASHelperS1AP::updatePersistedFromNasSecurityAlgorithmsOctet(std::uint8_t nasSecurityAlgorithmsOctet) {
    persisted_nas_security_algorithms_octet_ = nasSecurityAlgorithmsOctet;
    const std::uint8_t cipherNibble = nasSecurityAlgorithmsCipheringNibble(nasSecurityAlgorithmsOctet);
    if (cipherNibble == kNasCipheringAlgorithmNullEncryptionNibble) {
        persisted_null_encryption_indicator_ = NasSecurityContextNullEncryptionIndicator::NullEncryptionActive;
    } else {
        persisted_null_encryption_indicator_ = NasSecurityContextNullEncryptionIndicator::Encrypted;
    }
}

bool NASHelperS1AP::tryGetSecurityModeCommandNasSecurityAlgorithmsOctet(const PlainNasPrefix& plain,
                                                                        std::uint8_t& nasSecurityAlgorithmsOctetOut) {
    if (!isEpsMobilityManagementNas(plain.extended_protocol_discriminator)) {
        return false;
    }
    if (plain.message_type != kEmmMessageTypeSecurityModeCommand) {
        return false;
    }
    if (plain.information_element_octet_count < 1U || plain.information_elements == nullptr) {
        return false;
    }
    nasSecurityAlgorithmsOctetOut = plain.information_elements[0];
    return true;
}

bool NASHelperS1AP::tryParseNasMessageContainerValueWithEmptyContext(const std::uint8_t* const valueOctets,
                                                                     const std::size_t valueOctetCount,
                                                                     ContainedNasPduParse& out) {
    out = ContainedNasPduParse{};

    if (valueOctets == nullptr || valueOctetCount == 0U) {
        return false;
    }

    PlainNasPrefix plain{};
    if (tryParsePlainNasPrefix(valueOctets, valueOctetCount, plain)) {
        out.kind = ContainedNasPduKind::Plain;
        out.plain = plain;
        return true;
    }

    NASHelperS1AP emptyContext{};
    SecurityProtectedNasEnvelope sec{};
    if (emptyContext.tryParseSecurityProtectedNasEnvelope(valueOctets, valueOctetCount, sec)) {
        out.kind = ContainedNasPduKind::SecurityProtected;
        out.secured = sec;
        return true;
    }

    return false;
}

/// Parses TS 24.301 **plain NAS** (item 1): (a)–(d) header octets then (e) IEs; see @ref NASHelperS1AP class comment.
bool NASHelperS1AP::tryParsePlainNasPrefix(const std::uint8_t* octets,
                                           std::size_t octetCount,
                                           PlainNasPrefix& out,
                                           const bool innerTreatCipheredSecurityAsPlainLayout) {
    if (octetCount < 1U) {
        return false;
    }
    const std::uint8_t first = octets[0];
    const std::uint8_t secType = securityHeaderTypeFromOctet1(first);
    if (secType != 0U) {
        if (!innerTreatCipheredSecurityAsPlainLayout ||
            !securityHeaderTypeIndicatesCipheredNasPayload(first)) {
            return false;
        }
    }

    const std::uint8_t pd = protocolDiscriminatorFromFirstOctet(first);
    out.extended_protocol_discriminator = pd;
    out.octet1 = first;

    if (isEpsSessionManagementNas(pd)) {
        if (octetCount < kPlainEsmHeaderOctets) {
            return false;
        }
        out.octet2 = octets[1];
        out.procedure_transaction_identity = octets[2];
        out.message_type = octets[3];
        out.information_elements = octets + kPlainEsmHeaderOctets;
        out.information_element_octet_count = octetCount - kPlainEsmHeaderOctets;
        return true;
    }

    if (!isEpsMobilityManagementNas(pd)) {
        return false;
    }

    if (octetCount < kPlainEmmHeaderOctets) {
        return false;
    }
    out.octet2 = octets[1];
    out.procedure_transaction_identity = 0;
    out.message_type = octets[1];
    out.information_elements = octets + kPlainEmmHeaderOctets;
    out.information_element_octet_count = octetCount - kPlainEmmHeaderOctets;
    return true;
}

/// Parses TS 24.301 **security-protected NAS** (item 2): outer (a)–(d) then (e) inner plain NAS (item 1).
bool NASHelperS1AP::tryParseSecurityProtectedNasEnvelope(const std::uint8_t* octets,
                                                         std::size_t octetCount,
                                                         SecurityProtectedNasEnvelope& out) {
    if (octetCount < kSecurityProtectedOuterOctets) {
        return false;
    }
    if (securityHeaderTypeFromOctet1(octets[0]) == 0U) {
        return false;
    }

    out.preceding_message_nas_security_algorithms_octet = persisted_nas_security_algorithms_octet_;
    if (persisted_null_encryption_indicator_ != NasSecurityContextNullEncryptionIndicator::CipheringDisabled) {
        out.preceding_message_ciphering_indicator = persisted_null_encryption_indicator_;
    } else {
        out.preceding_message_ciphering_indicator.reset();
    }

    const std::uint8_t* const inner = octets + kSecurityProtectedOuterOctets;
    const std::size_t innerOctetCount = octetCount - kSecurityProtectedOuterOctets;

    const std::uint8_t first = octets[0];
    out.extended_protocol_discriminator = protocolDiscriminatorFromFirstOctet(first);
    out.octet1_security_header = first;
    out.security_header_type = securityHeaderTypeFromOctet1(first);
    static constexpr std::size_t kMacOffset = 1;
    std::copy_n(octets + kMacOffset, kMacOctets, out.message_authentication_code.begin());
    out.sequence_number = octets[kMacOffset + kMacOctets];
    out.inner_nas_octets = inner;
    out.inner_nas_octet_count = innerOctetCount;
    out.inner_ciphering_indicator.reset();
    out.inner_nas_security_algorithms_octet.reset();

    PlainNasPrefix innerPlain{};
    if (out.security_header_type == kSecurityHeaderTypeInnerNasSecurityAlgorithms &&
        tryParsePlainNasPrefix(inner, innerOctetCount, innerPlain, true)) {
        std::uint8_t nasSecAlg{};
        if (tryGetSecurityModeCommandNasSecurityAlgorithmsOctet(innerPlain, nasSecAlg)) {
            out.inner_nas_security_algorithms_octet = nasSecAlg;
            const std::uint8_t cipherNibble = nasSecurityAlgorithmsCipheringNibble(nasSecAlg);
            if (cipherNibble == kNasCipheringAlgorithmNullEncryptionNibble) {
                out.inner_ciphering_indicator = NasSecurityContextNullEncryptionIndicator::NullEncryptionActive;
            } else {
                out.inner_ciphering_indicator = NasSecurityContextNullEncryptionIndicator::Encrypted;
            }
        }
    }
    return true;
}

void NASHelperS1AP::processNasOctetStream(const std::uint8_t* octets,
                                          std::size_t octetCount,
                                          NasSecurityContextNullEncryptionIndicator nullEncryptionIndicator) {
    applyCallerNullEncryptionHint(nullEncryptionIndicator);

    PlainNasPrefix plain{};
    if (tryParsePlainNasPrefix(octets, octetCount, plain)) {
        std::uint8_t nasSecAlg{};
        if (tryGetSecurityModeCommandNasSecurityAlgorithmsOctet(plain, nasSecAlg)) {
            updatePersistedFromNasSecurityAlgorithmsOctet(nasSecAlg);
        }
        return;
    }

    SecurityProtectedNasEnvelope secured{};
    if (tryParseSecurityProtectedNasEnvelope(octets, octetCount, secured)) {
        if (secured.inner_nas_security_algorithms_octet.has_value()) {
            updatePersistedFromNasSecurityAlgorithmsOctet(*secured.inner_nas_security_algorithms_octet);
        }
        PlainNasPrefix inner_plain{};
        const bool innerLooksPlain =
            (persisted_null_encryption_indicator_ != NasSecurityContextNullEncryptionIndicator::Encrypted) &&
            tryParsePlainNasPrefix(secured.inner_nas_octets, secured.inner_nas_octet_count, inner_plain, true);
        (void)innerLooksPlain;
        (void)inner_plain;
    }
}

namespace {

void pushUniqueString(std::vector<std::string>& v, const char* s) {
    for (const auto& x : v) {
        if (x == s) {
            return;
        }
    }
    v.emplace_back(s);
}

void appendEpsMobileIdentityBcdDigits(std::string& out, const std::uint8_t* v, std::size_t len, bool oddNumberOfDigits) {
    if (len == 0U) {
        return;
    }
    const unsigned d1 = (static_cast<unsigned>(v[0]) >> 4) & 0x0FU;
    if (d1 <= 9U) {
        out.push_back(static_cast<char>('0' + d1));
    } else if (d1 != 0x0FU) {
        out.push_back('?');
    }
    for (std::size_t i = 1; i < len; ++i) {
        const unsigned lo = static_cast<unsigned>(v[i]) & 0x0FU;
        const unsigned hi = (static_cast<unsigned>(v[i]) >> 4) & 0x0FU;
        const bool last = (i + 1U == len);
        if (lo <= 9U) {
            out.push_back(static_cast<char>('0' + lo));
        } else if (lo != 0x0FU) {
            out.push_back('?');
        }
        if (last && !oddNumberOfDigits) {
            if (hi != 0x0FU && hi <= 9U) {
                out.push_back(static_cast<char>('0' + hi));
            }
        } else {
            if (hi <= 9U) {
                out.push_back(static_cast<char>('0' + hi));
            } else if (hi != 0x0FU) {
                out.push_back('?');
            }
        }
    }
}

void printHexSpaced(std::ostream& os, const std::uint8_t* p, std::size_t n) {
    for (std::size_t j = 0; j < n; ++j) {
        if (j > 0U) {
            os << ' ';
        }
        os << std::hex << std::setw(2) << std::setfill('0') << static_cast<unsigned>(p[j]);
    }
    os << std::dec << std::setfill(' ');
}

/// TS 24.301 mobile identity (9.9.3.12): first value octet — type in bits 1–3 (mask 0x07).
unsigned epsMobileIdentityTypeFromFirstValueOctet(std::uint8_t firstValueOctet) {
    return static_cast<unsigned>(firstValueOctet & 0x07U);
}

void appendEpsMobileIdentityLabels(const std::uint8_t* value, std::size_t len, std::vector<std::string>& labels) {
    if (value == nullptr || len < 1U) {
        return;
    }
    const unsigned t = epsMobileIdentityTypeFromFirstValueOctet(value[0]);
    switch (t) {
        case 0U:
            pushUniqueString(labels, "EPS_mobile_identity");
            return;
        case 1U:
            pushUniqueString(labels, "IMSI");
            return;
        case 2U:
            pushUniqueString(labels, "IMEI");
            return;
        case 3U:
            pushUniqueString(labels, "IMEISV");
            return;
        case 4U:
            pushUniqueString(labels, "TMSI/P-TMSI/M-TMSI");
            return;
        case 5U:
            pushUniqueString(labels, "TMGI");
            return;
        case 6U:
            pushUniqueString(labels, "GUTI");
            return;
        case 7U:
            pushUniqueString(labels, "no identity");
            return;
        default:
            pushUniqueString(labels, "EPS_mobile_identity");
            return;
    }
}

}  // namespace

static void pushEpsMobileIdentitySummaryEntry(std::vector<NASHelperS1AP::MobileIdentitySummaryEntry>& out,
                                              std::string layer,
                                              std::string field,
                                              const std::uint8_t* v,
                                              std::size_t n) {
    if (v == nullptr || n == 0U) {
        return;
    }
    NASHelperS1AP::MobileIdentitySummaryEntry e;
    e.layer = std::move(layer);
    e.field = std::move(field);
    e.kind = NASHelperS1AP::describeEpsMobileIdentityTypeOfIdentity(
        NASHelperS1AP::epsMobileIdentityTypeOfIdentityFromFirstValueOctet(v[0]));
    e.value.assign(v, v + n);
    out.push_back(std::move(e));
}

const char* NASHelperS1AP::describeEpsMobileIdentityTypeOfIdentity(std::uint8_t type321) {
    switch (type321 & 0x07U) {
        case 0:
            return "reserved";
        case 1:
            return "IMSI";
        case 2:
            return "IMEI";
        case 3:
            return "IMEISV";
        case 4:
            return "TMSI/P-TMSI/M-TMSI";
        case 5:
            return "TMGI";
        case 6:
            return "GUTI";
        case 7:
            return "no identity";
        default:
            return "?";
    }
}

void NASHelperS1AP::printEpsMobileIdentityValueBreakdown(std::ostream& os,
                                                         const std::uint8_t* value,
                                                         std::size_t valueLen,
                                                         const char* indent) {
    if (indent == nullptr) {
        indent = "";
    }
    if (value == nullptr || valueLen == 0U) {
        os << indent << "EPS_mobile_identity value: (empty)\n";
        return;
    }
    const std::uint8_t t = epsMobileIdentityTypeOfIdentityFromFirstValueOctet(value[0]);
    const bool oddEvenBit = epsMobileIdentityOddEvenIndication(value[0]);
    os << indent << "EPS_mobile_identity 9.9.3.12: type_of_identity(bits 3-1)=" << static_cast<unsigned>(t) << " ("
       << describeEpsMobileIdentityTypeOfIdentity(t) << "), odd_even_indication(bit 4)="
       << (oddEvenBit ? "1 (odd number of digits)" : "0 (even number of digits)") << '\n';

    switch (t) {
        case 6: {
            const unsigned hi = (static_cast<unsigned>(value[0]) >> 4) & 0x0FU;
            if (hi != 0x0FU) {
                os << indent << "  note: GUTI expects bits 8-5 of first value octet=1111, got 0x" << std::hex << hi
                   << std::dec << '\n';
            }
            if (valueLen < 11U) {
                os << indent << "  GUTI fields: length " << valueLen
                   << " octets (need >=11 for PLMN+MMEGI+MMEC+M-TMSI)\n";
                os << indent << "  remainder: ";
                printHexSpaced(os, value, valueLen);
                os << '\n';
                return;
            }
            const unsigned mcc1 = static_cast<unsigned>(value[1]) & 0x0FU;
            const unsigned mcc2 = (static_cast<unsigned>(value[1]) >> 4) & 0x0FU;
            const unsigned mcc3 = static_cast<unsigned>(value[2]) & 0x0FU;
            const unsigned mnc3 = (static_cast<unsigned>(value[2]) >> 4) & 0x0FU;
            const unsigned mnc1 = static_cast<unsigned>(value[3]) & 0x0FU;
            const unsigned mnc2 = (static_cast<unsigned>(value[3]) >> 4) & 0x0FU;
            auto plmnDigit = [](unsigned d) -> char {
                return (d <= 9U) ? static_cast<char>('0' + d) : '?';
            };
            os << indent << "  PLMN MCC: " << plmnDigit(mcc1) << plmnDigit(mcc2) << plmnDigit(mcc3) << " MNC: ";
            if (mnc3 == 0x0FU) {
                os << plmnDigit(mnc1) << plmnDigit(mnc2) << " (2-digit MNC; octet 5 bits 8-5 padded 1111)\n";
            } else {
                os << plmnDigit(mnc1) << plmnDigit(mnc2) << plmnDigit(mnc3) << '\n';
            }
            const std::uint16_t mmegi = static_cast<std::uint16_t>((static_cast<unsigned>(value[4]) << 8U) |
                                                                   static_cast<unsigned>(value[5]));
            const std::uint8_t mmec = value[6];
            const std::uint32_t mtmsi =
                (static_cast<std::uint32_t>(value[7]) << 24) | (static_cast<std::uint32_t>(value[8]) << 16) |
                (static_cast<std::uint32_t>(value[9]) << 8) | static_cast<std::uint32_t>(value[10]);
            os << indent << "  MME group ID: 0x" << std::hex << std::setw(4) << std::setfill('0')
               << static_cast<unsigned>(mmegi) << " MME code: 0x" << std::setw(2) << static_cast<unsigned>(mmec)
               << " M-TMSI: 0x" << std::setw(8) << static_cast<unsigned>(mtmsi) << std::dec << std::setfill(' ') << '\n';
            if (valueLen > 11U) {
                os << indent << "  trailing value octets: ";
                printHexSpaced(os, value + 11U, valueLen - 11U);
                os << '\n';
            }
            return;
        }
        case 1:
        case 2:
        case 3: {
            std::string digits;
            appendEpsMobileIdentityBcdDigits(digits, value, valueLen, oddEvenBit);
            os << indent << "  BCD digits: " << (digits.empty() ? "(none)" : digits.c_str()) << '\n';
            return;
        }
        case 4:
            if (valueLen <= 1U) {
                os << indent << "  TMSI/P-TMSI/M-TMSI: (no payload octets after identity header)\n";
            } else {
                os << indent << "  identity octets after header (" << (valueLen - 1U) << "): ";
                printHexSpaced(os, value + 1U, valueLen - 1U);
                os << '\n';
            }
            return;
        case 5:
            if (valueLen <= 1U) {
                os << indent << "  TMGI: (no payload octets after identity header)\n";
            } else {
                os << indent << "  TMGI value octets (" << (valueLen - 1U) << "): ";
                printHexSpaced(os, value + 1U, valueLen - 1U);
                os << '\n';
            }
            return;
        case 7:
            os << indent << "  (no identity)\n";
            return;
        case 0:
        default:
            os << indent << "  raw value: ";
            printHexSpaced(os, value, valueLen);
            os << '\n';
            return;
    }
}

std::vector<std::string> NASHelperS1AP::collectMobileIdentifierLabels(const PlainNasPrefix& plain) {
    std::vector<std::string> labels;
    if (!isEpsMobilityManagementNas(plain.extended_protocol_discriminator)) {
        return labels;
    }

    const std::uint8_t* ie = plain.information_elements;
    const std::size_t n = plain.information_element_octet_count;

    if (plain.message_type == kEmmMessageTypeAttachRequest) {
        if (ie == nullptr) {
            return labels;
        }
        AttachRequestInformationElementsParse ar{};
        if (tryParseAttachRequestInformationElements(ie, n, ar) && ar.ok) {
            appendEpsMobileIdentityLabels(ar.mandatory.eps_mobile_identity_value,
                                          ar.mandatory.eps_mobile_identity_value_octet_count, labels);
            for (const auto& opt : ar.optionals) {
                if (opt.encoding == AttachRequestOptionalInformationElement::Encoding::Tlv && opt.iei == 0x50U &&
                    !opt.value.empty()) {
                    appendEpsMobileIdentityLabels(opt.value.data(), opt.value.size(), labels);
                }
            }
            return labels;
        }
        if (n < 2U) {
            return labels;
        }
        const std::uint8_t len = ie[1];
        if (2U + static_cast<std::size_t>(len) > n) {
            return labels;
        }
        appendEpsMobileIdentityLabels(ie + 2U, static_cast<std::size_t>(len), labels);
        return labels;
    }

    if (plain.message_type == kEmmMessageTypeAttachAccept) {
        if (ie == nullptr) {
            return labels;
        }
        AttachAcceptInformationElementsParse aa{};
        if (tryParseAttachAcceptInformationElements(ie, n, aa) && aa.ok) {
            for (const auto& opt : aa.optionals) {
                if (opt.encoding == AttachAcceptOptionalInformationElement::Encoding::Tlv && opt.iei == 0x50U &&
                    !opt.value.empty()) {
                    appendEpsMobileIdentityLabels(opt.value.data(), opt.value.size(), labels);
                }
            }
            return labels;
        }
        return labels;
    }

    if (plain.message_type == kEmmMessageTypeDetachRequest) {
        if (ie == nullptr) {
            return labels;
        }
        DetachRequestInformationElementsParse dr{};
        if (tryParseDetachRequestInformationElements(ie, n, dr) && dr.ok) {
            appendEpsMobileIdentityLabels(dr.mandatory.eps_mobile_identity_value,
                                          dr.mandatory.eps_mobile_identity_value_octet_count, labels);
            return labels;
        }
        if (n < 2U) {
            return labels;
        }
        const std::uint8_t len = ie[1];
        if (2U + static_cast<std::size_t>(len) > n) {
            return labels;
        }
        appendEpsMobileIdentityLabels(ie + 2U, static_cast<std::size_t>(len), labels);
        return labels;
    }

    if (plain.message_type == kEmmMessageTypeIdentityResponse) {
        if (ie == nullptr) {
            return labels;
        }
        IdentityResponseInformationElementsParse idr{};
        if (tryParseIdentityResponseInformationElements(ie, n, idr) && idr.ok) {
            appendEpsMobileIdentityLabels(idr.mobile_identity_value, idr.mobile_identity_value_octet_count, labels);
            return labels;
        }
        if (n < 1U) {
            return labels;
        }
        const std::uint8_t len = ie[0];
        if (1U + static_cast<std::size_t>(len) > n) {
            return labels;
        }
        appendEpsMobileIdentityLabels(ie + 1U, static_cast<std::size_t>(len), labels);
        return labels;
    }

    if (plain.message_type == kEmmMessageTypeGutiReallocationCommand) {
        if (ie == nullptr) {
            return labels;
        }
        GutiReallocationCommandInformationElementsParse gr{};
        if (tryParseGutiReallocationCommandInformationElements(ie, n, gr) && gr.ok) {
            appendEpsMobileIdentityLabels(gr.mandatory.guti_eps_mobile_identity_value,
                                          gr.mandatory.guti_eps_mobile_identity_value_octet_count, labels);
            return labels;
        }
        if (n < 2U) {
            return labels;
        }
        const std::uint8_t len = ie[0];
        if (1U + static_cast<std::size_t>(len) > n) {
            return labels;
        }
        appendEpsMobileIdentityLabels(ie + 1U, static_cast<std::size_t>(len), labels);
        return labels;
    }

    if (plain.message_type == kEmmMessageTypeTrackingAreaUpdateRequest) {
        if (ie == nullptr) {
            return labels;
        }
        TrackingAreaUpdateRequestInformationElementsParse tau{};
        if (tryParseTrackingAreaUpdateRequestInformationElements(ie, n, tau) && tau.ok) {
            appendEpsMobileIdentityLabels(tau.mandatory.old_guti_eps_mobile_identity_value,
                                          tau.mandatory.old_guti_eps_mobile_identity_value_octet_count, labels);
            for (const auto& opt : tau.optionals) {
                if (opt.encoding == TrackingAreaUpdateRequestOptionalInformationElement::Encoding::Tlv && opt.iei == 0x50U &&
                    !opt.value.empty()) {
                    appendEpsMobileIdentityLabels(opt.value.data(), opt.value.size(), labels);
                }
            }
            return labels;
        }
        if (n < 1U + TrackingAreaUpdateRequestMandatoryFields::kOldGutiLvTotalOctets) {
            return labels;
        }
        const std::uint8_t gutiLen = ie[1];
        if (gutiLen + 1U != TrackingAreaUpdateRequestMandatoryFields::kOldGutiLvTotalOctets) {
            return labels;
        }
        appendEpsMobileIdentityLabels(ie + 2U, static_cast<std::size_t>(gutiLen), labels);
        return labels;
    }

    if (plain.message_type == kEmmMessageTypeTrackingAreaUpdateAccept) {
        if (ie == nullptr) {
            return labels;
        }
        TrackingAreaUpdateAcceptInformationElementsParse tau{};
        if (tryParseTrackingAreaUpdateAcceptInformationElements(ie, n, tau) && tau.ok) {
            for (const auto& opt : tau.optionals) {
                if (opt.encoding == TrackingAreaUpdateAcceptOptionalInformationElement::Encoding::Tlv && opt.iei == 0x50U &&
                    !opt.value.empty()) {
                    appendEpsMobileIdentityLabels(opt.value.data(), opt.value.size(), labels);
                }
            }
            return labels;
        }
        return labels;
    }

    if (plain.message_type == kEmmMessageTypeSecurityModeComplete) {
        if (ie == nullptr) {
            return labels;
        }
        SecurityModeCompleteInformationElementsParse sm{};
        if (!tryParseSecurityModeCompleteInformationElements(ie, n, sm) || !sm.ok) {
            return labels;
        }
        for (const auto& o : sm.optionals) {
            if (o.iei == 0x23U && !o.value.empty()) {
                appendEpsMobileIdentityLabels(o.value.data(), o.value.size(), labels);
            }
        }
        return labels;
    }

    return labels;
}

std::vector<NASHelperS1AP::MobileIdentitySummaryEntry> NASHelperS1AP::collectMobileIdentitySummaries(
    const PlainNasPrefix& plain,
    const std::string& layer) {
    std::vector<MobileIdentitySummaryEntry> out;
    if (!isEpsMobilityManagementNas(plain.extended_protocol_discriminator)) {
        return out;
    }

    const std::uint8_t* ie = plain.information_elements;
    const std::size_t n = plain.information_element_octet_count;

    if (plain.message_type == kEmmMessageTypeAttachRequest) {
        if (ie == nullptr) {
            return out;
        }
        AttachRequestInformationElementsParse ar{};
        if (tryParseAttachRequestInformationElements(ie, n, ar) && ar.ok) {
            pushEpsMobileIdentitySummaryEntry(out, layer, "EPS_mobile_identity (Attach request mandatory)",
                                              ar.mandatory.eps_mobile_identity_value,
                                              ar.mandatory.eps_mobile_identity_value_octet_count);
            for (const auto& o : ar.optionals) {
                if (o.encoding == AttachRequestOptionalInformationElement::Encoding::Tlv && o.iei == 0x50U &&
                    !o.value.empty()) {
                    pushEpsMobileIdentitySummaryEntry(out, layer, "EPS_mobile_identity (Attach request optional IEI 0x50)",
                                                      o.value.data(), o.value.size());
                }
            }
            return out;
        }
        if (n < 2U) {
            return out;
        }
        const std::uint8_t len = ie[1];
        if (len == 0U || 2U + static_cast<std::size_t>(len) > n) {
            return out;
        }
        pushEpsMobileIdentitySummaryEntry(out, layer, "EPS_mobile_identity (Attach request, heuristic LV)", ie + 2U,
                                          static_cast<std::size_t>(len));
        return out;
    }

    if (plain.message_type == kEmmMessageTypeAttachAccept) {
        if (ie == nullptr) {
            return out;
        }
        AttachAcceptInformationElementsParse aa{};
        if (tryParseAttachAcceptInformationElements(ie, n, aa) && aa.ok) {
            for (const auto& opt : aa.optionals) {
                if (opt.encoding == AttachAcceptOptionalInformationElement::Encoding::Tlv && opt.iei == 0x50U &&
                    !opt.value.empty()) {
                    pushEpsMobileIdentitySummaryEntry(out, layer,
                                                      "EPS_mobile_identity (Attach accept optional IEI 0x50)",
                                                      opt.value.data(), opt.value.size());
                }
            }
            return out;
        }
        return out;
    }

    if (plain.message_type == kEmmMessageTypeDetachRequest) {
        if (ie == nullptr) {
            return out;
        }
        DetachRequestInformationElementsParse dr{};
        if (tryParseDetachRequestInformationElements(ie, n, dr) && dr.ok) {
            pushEpsMobileIdentitySummaryEntry(out, layer, "EPS_mobile_identity (Detach request mandatory)",
                                              dr.mandatory.eps_mobile_identity_value,
                                              dr.mandatory.eps_mobile_identity_value_octet_count);
            return out;
        }
        if (n < 2U) {
            return out;
        }
        const std::uint8_t len = ie[1];
        if (len == 0U || 2U + static_cast<std::size_t>(len) > n) {
            return out;
        }
        pushEpsMobileIdentitySummaryEntry(out, layer, "EPS_mobile_identity (Detach request, heuristic LV)", ie + 2U,
                                          static_cast<std::size_t>(len));
        return out;
    }

    if (plain.message_type == kEmmMessageTypeIdentityResponse) {
        if (ie == nullptr) {
            return out;
        }
        IdentityResponseInformationElementsParse idr{};
        if (tryParseIdentityResponseInformationElements(ie, n, idr) && idr.ok) {
            pushEpsMobileIdentitySummaryEntry(out, layer, "EPS_mobile_identity (Identity response mandatory)",
                                              idr.mobile_identity_value, idr.mobile_identity_value_octet_count);
            return out;
        }
        if (n < 1U) {
            return out;
        }
        const std::uint8_t len = ie[0];
        if (len == 0U || 1U + static_cast<std::size_t>(len) > n) {
            return out;
        }
        pushEpsMobileIdentitySummaryEntry(out, layer, "EPS_mobile_identity (Identity response, heuristic LV)", ie + 1U,
                                          static_cast<std::size_t>(len));
        return out;
    }

    if (plain.message_type == kEmmMessageTypeGutiReallocationCommand) {
        if (ie == nullptr) {
            return out;
        }
        GutiReallocationCommandInformationElementsParse gr{};
        if (tryParseGutiReallocationCommandInformationElements(ie, n, gr) && gr.ok) {
            pushEpsMobileIdentitySummaryEntry(out, layer, "EPS_mobile_identity (GUTI reallocation command mandatory)",
                                              gr.mandatory.guti_eps_mobile_identity_value,
                                              gr.mandatory.guti_eps_mobile_identity_value_octet_count);
            return out;
        }
        if (n < 2U) {
            return out;
        }
        const std::uint8_t len = ie[0];
        if (len == 0U || 1U + static_cast<std::size_t>(len) > n) {
            return out;
        }
        pushEpsMobileIdentitySummaryEntry(out, layer, "EPS_mobile_identity (GUTI realloc, heuristic LV)", ie + 1U,
                                          static_cast<std::size_t>(len));
        return out;
    }

    if (plain.message_type == kEmmMessageTypeTrackingAreaUpdateRequest) {
        if (ie == nullptr) {
            return out;
        }
        TrackingAreaUpdateRequestInformationElementsParse tau{};
        if (tryParseTrackingAreaUpdateRequestInformationElements(ie, n, tau) && tau.ok) {
            pushEpsMobileIdentitySummaryEntry(out, layer, "EPS_mobile_identity (TAU request Old GUTI mandatory)",
                                              tau.mandatory.old_guti_eps_mobile_identity_value,
                                              tau.mandatory.old_guti_eps_mobile_identity_value_octet_count);
            for (const auto& opt : tau.optionals) {
                if (opt.encoding == TrackingAreaUpdateRequestOptionalInformationElement::Encoding::Tlv &&
                    opt.iei == 0x50U && !opt.value.empty()) {
                    pushEpsMobileIdentitySummaryEntry(out, layer, "EPS_mobile_identity (TAU request optional IEI 0x50)",
                                                      opt.value.data(), opt.value.size());
                }
            }
            return out;
        }
        if (n < 1U + TrackingAreaUpdateRequestMandatoryFields::kOldGutiLvTotalOctets) {
            return out;
        }
        const std::uint8_t gutiLen = ie[1];
        if (gutiLen + 1U != TrackingAreaUpdateRequestMandatoryFields::kOldGutiLvTotalOctets) {
            return out;
        }
        pushEpsMobileIdentitySummaryEntry(out, layer, "EPS_mobile_identity (TAU request, heuristic Old GUTI LV)",
                                          ie + 2U, static_cast<std::size_t>(gutiLen));
        return out;
    }

    if (plain.message_type == kEmmMessageTypeTrackingAreaUpdateAccept) {
        if (ie == nullptr) {
            return out;
        }
        TrackingAreaUpdateAcceptInformationElementsParse tau{};
        if (tryParseTrackingAreaUpdateAcceptInformationElements(ie, n, tau) && tau.ok) {
            for (const auto& opt : tau.optionals) {
                if (opt.encoding == TrackingAreaUpdateAcceptOptionalInformationElement::Encoding::Tlv &&
                    opt.iei == 0x50U && !opt.value.empty()) {
                    pushEpsMobileIdentitySummaryEntry(out, layer,
                                                      "EPS_mobile_identity (TAU accept optional IEI 0x50)",
                                                      opt.value.data(), opt.value.size());
                }
            }
            return out;
        }
        return out;
    }

    if (plain.message_type == kEmmMessageTypeSecurityModeComplete) {
        if (ie == nullptr) {
            return out;
        }
        SecurityModeCompleteInformationElementsParse sm{};
        if (!tryParseSecurityModeCompleteInformationElements(ie, n, sm) || !sm.ok) {
            return out;
        }
        for (const auto& o : sm.optionals) {
            if (o.iei == 0x23U && !o.value.empty()) {
                pushEpsMobileIdentitySummaryEntry(
                    out, layer, "EPS_mobile_identity (Security mode complete optional IEI 0x23)", o.value.data(),
                    o.value.size());
            }
        }
        return out;
    }

    return out;
}

const char* NASHelperS1AP::describeEpsSecurityHeaderTypeTable931(const std::uint8_t securityHeaderTypeNibble) {
    switch (securityHeaderTypeNibble) {
        case kSecurityHeaderTypePlain:
            return "plain NAS, not security protected";
        case kSecurityHeaderTypeIntegrityProtected:
            return "integrity protected";
        case kSecurityHeaderTypeIntegrityProtectedAndCiphered:
            return "integrity protected and ciphered";
        case kSecurityHeaderTypeIntegrityProtectedNewEpsSecurityContext:
            return "integrity protected with new EPS security context";
        case kSecurityHeaderTypeIntegrityProtectedAndCipheredNewEpsSecurityContext:
            return "integrity protected and ciphered with new EPS security context";
        case kSecurityHeaderTypeIntegrityProtectedPartiallyCiphered:
            return "integrity protected and partially ciphered NAS message";
        case kSecurityHeaderTypeEmmTransport:
            return "EMM TRANSPORT";
        case kSecurityHeaderTypeServiceRequest:
            return "SERVICE REQUEST";
        default:
            break;
    }
    if (securityHeaderTypeNibble >= 0x0DU) {
        return "SERVICE REQUEST (NOTE 3: interpret as 1100)";
    }
    return nullptr;
}

const char* NASHelperS1AP::describeEpsNasMessageType(const std::uint8_t protocolDiscriminator,
                                                     const std::uint8_t messageType) {
    if (isEpsMobilityManagementNas(protocolDiscriminator)) {
        switch (messageType) {
            case 0x41:
                return "Attach request";
            case kEmmMessageTypeAttachAccept:
                return "Attach accept";
            case 0x43:
                return "Attach complete";
            case 0x44:
                return "Attach reject";
            case kEmmMessageTypeDetachRequest:
                return "Detach request";
            case kEmmMessageTypeDetachAccept:
                return "Detach accept";
            case NASHelperS1AP::kEmmMessageTypeTrackingAreaUpdateRequest:
                return "Tracking area update request";
            case NASHelperS1AP::kEmmMessageTypeTrackingAreaUpdateAccept:
                return "Tracking area update accept";
            case 0x4A:
                return "Tracking area update complete";
            case 0x4B:
                return "Tracking area update reject";
            case 0x4C:
                return "Extended service request";
            case NASHelperS1AP::kEmmMessageTypeControlPlaneServiceRequest:
                return "Control plane service request";
            case 0x4E:
                return "Service reject";
            case NASHelperS1AP::kEmmMessageTypeServiceAccept:
                return "Service accept";
            case kEmmMessageTypeGutiReallocationCommand:
                return "GUTI reallocation command";
            case 0x51:
                return "GUTI reallocation complete";
            case kEmmMessageTypeAuthenticationRequest:
                return "Authentication request";
            case kEmmMessageTypeAuthenticationResponse:
                return "Authentication response";
            case 0x54:
                return "Authentication reject";
            case kEmmMessageTypeIdentityRequest:
                return "Identity request";
            case kEmmMessageTypeIdentityResponse:
                return "Identity response";
            case 0x5C:
                return "Authentication failure";
            case kEmmMessageTypeSecurityModeCommand:
                return "Security mode command";
            case kEmmMessageTypeSecurityModeComplete:
                return "Security mode complete";
            case 0x5F:
                return "Security mode reject";
            case 0x60:
                return "EMM status";
            case kEmmMessageTypeEmmInformation:
                return "EMM information";
            case kEmmMessageTypeDownlinkNasTransport:
                return "Downlink NAS transport";
            case kEmmMessageTypeUplinkNasTransport:
                return "Uplink NAS transport";
            case 0x64:
                return "CS service notification";
            case NASHelperS1AP::kEmmMessageTypeDownlinkGenericNasTransport:
                return "Downlink generic NAS transport";
            case NASHelperS1AP::kEmmMessageTypeUplinkGenericNasTransport:
                return "Uplink generic NAS transport";
            default:
                return nullptr;
        }
    }

    if (isEpsSessionManagementNas(protocolDiscriminator)) {
        switch (messageType) {
            case 0xC1:
                return "Activate default EPS bearer context request";
            case 0xC2:
                return "Activate default EPS bearer context accept";
            case 0xC3:
                return "Activate default EPS bearer context reject";
            case 0xC5:
                return "Activate dedicated EPS bearer context request";
            case 0xC6:
                return "Activate dedicated EPS bearer context accept";
            case 0xC7:
                return "Activate dedicated EPS bearer context reject";
            case 0xC9:
                return "Modify EPS bearer context request";
            case 0xCA:
                return "Modify EPS bearer context accept";
            case 0xCB:
                return "Modify EPS bearer context reject";
            case 0xCD:
                return "Deactivate EPS bearer context request";
            case 0xCE:
                return "Deactivate EPS bearer context accept";
            case 0xD0:
                return "PDN connectivity request";
            case 0xD1:
                return "PDN connectivity reject";
            case 0xD2:
                return "PDN disconnect request";
            case 0xD3:
                return "PDN disconnect reject";
            case 0xD4:
                return "Bearer resource allocation request";
            case 0xD5:
                return "Bearer resource allocation reject";
            case 0xD6:
                return "Bearer resource modification request";
            case 0xD7:
                return "Bearer resource modification reject";
            case 0xD9:
                return "ESM information request";
            case 0xDA:
                return "ESM information response";
            case 0xDB:
                return "ESM notification";
            case 0xDC:
                return "ESM dummy message";
            case 0xE8:
                return "ESM status";
            case 0xE9:
                return "Remote UE report";
            case 0xEA:
                return "Remote UE report response";
            case 0xEB:
                return "ESM data transport";
            default:
                return nullptr;
        }
    }

    return nullptr;
}
