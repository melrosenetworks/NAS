#include "NASHelperNGAP.hpp"

namespace {

bool registrationRequestOptionalIsTlvE(std::uint8_t iei) {
    switch (iei) {
        case 0x77:
        case 0x70:
        case 0x74:
        case 0x7B:
        case 0x71:
        case 0x72:
            return true;
        default:
            return false;
    }
}

bool registrationRequestOptionalIsTlv(std::uint8_t iei) {
    switch (iei) {
        case 0x10:
        case 0x2E:
        case 0x2F:
        case 0x52:
        case 0x17:
        case 0x40:
        case 0x50:
        case 0x2B:
        case 0x25:
        case 0x18:
        case 0x51:
        case 0x53:
        case 0x41:
        case 0x42:
        case 0x60:
        case 0x6E:
        case 0x6A:
        case 0x67:
        case 0x35:
        case 0x48:
        case 0x1A:
        case 0x30:
        case 0x29:
        case 0x28:
        case 0x32:
        case 0x16:
        case 0x2A:
        case 0x3B:
        case 0x3C:
        case 0x3F:
        case 0x56:
        case 0x64:
            return true;
        default:
            return false;
    }
}

bool registrationRequestOptionalTv1HighNibble(std::uint8_t firstOctet) {
    const unsigned h = firstOctet >> 4U;
    return h >= 8U && h <= 12U;
}

}  // namespace

bool NASHelperNGAP::tryParseRegistrationRequestInformationElements(
    const std::uint8_t* const informationElements,
    const std::size_t informationElementOctetCount,
    RegistrationRequestInformationElementsParse& out) {
    out = RegistrationRequestInformationElementsParse{};

    if (informationElements == nullptr || informationElementOctetCount < 1U + 2U) {
        return false;
    }

    const std::uint8_t regNgKsi = informationElements[0];
    const std::uint16_t mobileIdentityValueLength =
        static_cast<std::uint16_t>((static_cast<unsigned>(informationElements[1]) << 8U) |
                                    static_cast<unsigned>(informationElements[2]));

    const std::size_t mandatoryTotal = 1U + 2U + static_cast<std::size_t>(mobileIdentityValueLength);
    if (mandatoryTotal < 3U || informationElementOctetCount < mandatoryTotal) {
        return false;
    }

    out.mandatory.registration_type_and_ngksi_octet = regNgKsi;
    out.mandatory.five_gs_mobile_identity_value = informationElements + 3U;
    out.mandatory.five_gs_mobile_identity_value_octet_count = mobileIdentityValueLength;
    out.mandatory.mandatory_total_octets = mandatoryTotal;

    std::size_t i = mandatoryTotal;
    while (i < informationElementOctetCount) {
        const std::uint8_t b = informationElements[i];

        if (registrationRequestOptionalIsTlvE(b)) {
            if (i + 3U > informationElementOctetCount) {
                break;
            }
            const std::uint16_t len =
                static_cast<std::uint16_t>((static_cast<unsigned>(informationElements[i + 1]) << 8U) |
                                           static_cast<unsigned>(informationElements[i + 2]));
            const std::size_t chunk = 3U + static_cast<std::size_t>(len);
            if (i + chunk > informationElementOctetCount || i + chunk < i) {
                break;
            }
            RegistrationRequestOptionalInformationElement opt{};
            opt.iei = b;
            opt.encoding = RegistrationRequestOptionalInformationElement::Encoding::TlvE;
            opt.value.assign(informationElements + i + 3, informationElements + i + 3 + len);
            out.optionals.push_back(std::move(opt));
            i += chunk;
            continue;
        }

        if (registrationRequestOptionalIsTlv(b)) {
            if (i + 2U > informationElementOctetCount) {
                break;
            }
            const std::uint8_t len = informationElements[i + 1];
            const std::size_t chunk = 2U + static_cast<std::size_t>(len);
            if (i + chunk > informationElementOctetCount || i + chunk < i) {
                break;
            }
            RegistrationRequestOptionalInformationElement opt{};
            opt.iei = b;
            opt.encoding = RegistrationRequestOptionalInformationElement::Encoding::Tlv;
            opt.value.assign(informationElements + i + 2, informationElements + i + 2 + len);
            out.optionals.push_back(std::move(opt));
            i += chunk;
            continue;
        }

        if (registrationRequestOptionalTv1HighNibble(b)) {
            RegistrationRequestOptionalInformationElement opt{};
            opt.iei = static_cast<std::uint8_t>(b >> 4U);
            opt.encoding = RegistrationRequestOptionalInformationElement::Encoding::Tv1;
            opt.tv1_octet = b;
            out.optionals.push_back(std::move(opt));
            i += 1U;
            continue;
        }

        out.unparsed_begin = informationElements + i;
        out.unparsed_octet_count = informationElementOctetCount - i;
        break;
    }

    out.ok = true;
    return true;
}
