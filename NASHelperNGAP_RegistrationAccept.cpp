#include "NASHelperNGAP.hpp"

namespace {

bool registrationAcceptOptionalIsTlvE(std::uint8_t iei) {
    switch (iei) {
        case 0x77:
        case 0x72:
        case 0x79:
        case 0x7A:
        case 0x73:
        case 0x78:
        case 0x76:
        case 0x74:
        case 0x75:
        case 0x7B:
        case 0x70:
        case 0x71:
        case 0x7C:
        case 0x7D:
            return true;
        default:
            return false;
    }
}

bool registrationAcceptOptionalIsTlv(std::uint8_t iei) {
    switch (iei) {
        case 0x4A:
        case 0x54:
        case 0x15:
        case 0x11:
        case 0x31:
        case 0x21:
        case 0x50:
        case 0x26:
        case 0x27:
        case 0x5E:
        case 0x5D:
        case 0x16:
        case 0x34:
        case 0x51:
        case 0x60:
        case 0x6E:
        case 0x6C:
        case 0x6B:
        case 0x6A:
        case 0x67:
        case 0x39:
        case 0x1B:
        case 0x1C:
        case 0x29:
        case 0x68:
        case 0x33:
        case 0x35:
        case 0x14:
        case 0x2C:
        case 0x13:
        case 0x1D:
        case 0x1E:
        case 0x3D:
        case 0x32:
        case 0x4B:
        case 0x4C:
        case 0x4F:
        case 0x5B:
        case 0x3C:
        case 0x5C:
        case 0x61:
        case 0x63:
        case 0x64:
            return true;
        default:
            return false;
    }
}

/// Type 1 TV (IEI in bits 5–8): 8-, 9-, A-, B-, D-, E- per TS 24.501 Registration accept optional IEs.
bool registrationAcceptOptionalTv1HighNibble(std::uint8_t firstOctet) {
    const unsigned h = firstOctet >> 4U;
    if (h >= 8U && h <= 11U) {
        return true;
    }
    return h == 13U || h == 14U;
}

}  // namespace

bool NASHelperNGAP::tryParseRegistrationAcceptInformationElements(
    const std::uint8_t* const informationElements,
    const std::size_t informationElementOctetCount,
    RegistrationAcceptInformationElementsParse& out) {
    out = RegistrationAcceptInformationElementsParse{};

    if (informationElements == nullptr || informationElementOctetCount < 1U) {
        return false;
    }

    const std::uint8_t lvLen = informationElements[0];
    const std::size_t mandatoryTotal = 1U + static_cast<std::size_t>(lvLen);
    if (mandatoryTotal < 1U || informationElementOctetCount < mandatoryTotal) {
        return false;
    }

    out.mandatory.five_gs_registration_result_length_octet = lvLen;
    out.mandatory.five_gs_registration_result_value = informationElements + 1U;
    out.mandatory.five_gs_registration_result_value_octet_count = static_cast<std::size_t>(lvLen);
    out.mandatory.mandatory_total_octets = mandatoryTotal;

    std::size_t i = mandatoryTotal;
    while (i < informationElementOctetCount) {
        const std::uint8_t b = informationElements[i];

        if (registrationAcceptOptionalIsTlvE(b)) {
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
            RegistrationAcceptOptionalInformationElement opt{};
            opt.iei = b;
            opt.encoding = RegistrationAcceptOptionalInformationElement::Encoding::TlvE;
            opt.value.assign(informationElements + i + 3, informationElements + i + 3 + len);
            out.optionals.push_back(std::move(opt));
            i += chunk;
            continue;
        }

        if (registrationAcceptOptionalIsTlv(b)) {
            if (i + 2U > informationElementOctetCount) {
                break;
            }
            const std::uint8_t len = informationElements[i + 1];
            const std::size_t chunk = 2U + static_cast<std::size_t>(len);
            if (i + chunk > informationElementOctetCount || i + chunk < i) {
                break;
            }
            RegistrationAcceptOptionalInformationElement opt{};
            opt.iei = b;
            opt.encoding = RegistrationAcceptOptionalInformationElement::Encoding::Tlv;
            opt.value.assign(informationElements + i + 2, informationElements + i + 2 + len);
            out.optionals.push_back(std::move(opt));
            i += chunk;
            continue;
        }

        if (registrationAcceptOptionalTv1HighNibble(b)) {
            RegistrationAcceptOptionalInformationElement opt{};
            opt.iei = static_cast<std::uint8_t>(b >> 4U);
            opt.encoding = RegistrationAcceptOptionalInformationElement::Encoding::Tv1;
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
