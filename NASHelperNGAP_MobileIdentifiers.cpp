#include "NASHelperNGAP.hpp"

#include <utility>

namespace {

// Optional IE classification must stay aligned with NASHelperNGAP_RegistrationRequest.cpp /
// NASHelperNGAP_RewriteIdentities.cpp walkers.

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

bool registrationAcceptOptionalTv1HighNibble(std::uint8_t firstOctet) {
    const unsigned h = firstOctet >> 4U;
    if (h >= 8U && h <= 11U) {
        return true;
    }
    return h == 13U || h == 14U;
}

void pushFiveGsMobileIdentityOccurrence(std::vector<std::uint8_t>& pdu,
                                        const std::uint8_t* value,
                                        std::size_t value_octet_count,
                                        std::string layer,
                                        std::string field,
                                        NasMobileIdentifierWireFormat wire,
                                        std::uint64_t& next_occurrence_id,
                                        std::vector<NasMobileIdentifierOccurrence>& out) {
    if (value == nullptr || value_octet_count == 0U) {
        return;
    }
    const std::uint8_t* const base = pdu.data();
    const std::uint8_t* const end = base + pdu.size();
    if (value < base || value + value_octet_count > end) {
        return;
    }
    const std::uint8_t t = static_cast<std::uint8_t>(value[0] & 0x07U);
    const bool odd = (value[0] & 0x08U) != 0U;

    NasMobileIdentifierOccurrence o;
    o.occurrence_id = next_occurrence_id++;
    o.offset = static_cast<std::size_t>(value - base);
    o.length = value_octet_count;
    o.semantic.layer = std::move(layer);
    o.semantic.field = std::move(field);
    o.encoding.wire_format = wire;
    o.encoding.type_of_identity = t;
    o.encoding.odd_number_of_digits = odd;
    o.encoding.suci_scheme_id = 255;

    if (t == 1U && value_octet_count >= 4U) {
        o.encoding.suci_scheme_id = value[3];
        if (value[3] == 0U) {
            o.kind = NasMobileIdentifierKind::SupiImsi;
        } else {
            o.kind = NasMobileIdentifierKind::Suci;
        }
    } else {
        o.kind = nas_mobile_identifier::fiveGsKindFromFirstValueOctet(value[0]);
    }

    o.decoded_digits = nas_mobile_identifier::decodeFiveGsMobileIdentityDigits(value, value_octet_count);
    out.push_back(std::move(o));
}

void appendPlain5gmmOccurrences(std::vector<std::uint8_t>& pdu,
                                const NASHelperNGAP::PlainNasPrefix& plain,
                                const std::string& layer,
                                std::uint64_t& next_occurrence_id,
                                std::vector<NasMobileIdentifierOccurrence>& out);

void enumerateSlice(std::vector<std::uint8_t>& pdu,
                    std::size_t off,
                    std::size_t len,
                    NASHelperNGAP& sec_for_protected_pdu,
                    bool inner_ciphered_plain_layout,
                    const std::string& layer,
                    std::uint64_t& next_occurrence_id,
                    std::vector<NasMobileIdentifierOccurrence>& out) {
    if (off > pdu.size() || len > pdu.size() - off) {
        return;
    }
    std::uint8_t* const slice = pdu.data() + off;

    NASHelperNGAP::PlainNasPrefix plain{};
    if (NASHelperNGAP::tryParsePlainNasPrefix(slice, len, plain, inner_ciphered_plain_layout)) {
        appendPlain5gmmOccurrences(pdu, plain, layer, next_occurrence_id, out);
        return;
    }

    NASHelperNGAP::SecurityProtectedNasEnvelope sec{};
    if (sec_for_protected_pdu.tryParseSecurityProtectedNasEnvelope(slice, len, sec)) {
        const std::size_t inner_off = static_cast<std::size_t>(sec.inner_nas_octets - pdu.data());
        NASHelperNGAP empty{};
        enumerateSlice(pdu, inner_off, sec.inner_nas_octet_count, empty, true, layer, next_occurrence_id, out);
    }
}

void appendPlain5gmmOccurrences(std::vector<std::uint8_t>& pdu,
                                const NASHelperNGAP::PlainNasPrefix& plain,
                                const std::string& layer,
                                std::uint64_t& next_occurrence_id,
                                std::vector<NasMobileIdentifierOccurrence>& out) {
    if (!NASHelperNGAP::is5gsMobilityManagementNas(plain.extended_protocol_discriminator)) {
        return;
    }
    if (NASHelperNGAP::collectMobileIdentifierLabels(plain).empty()) {
        return;
    }

    const std::uint8_t* const ie = plain.information_elements;
    const std::size_t n = plain.information_element_octet_count;

    switch (plain.message_type) {
        case NASHelperNGAP::k5gmmMessageTypeRegistrationRequest: {
            NASHelperNGAP::RegistrationRequestInformationElementsParse p{};
            if (!NASHelperNGAP::tryParseRegistrationRequestInformationElements(ie, n, p)) {
                break;
            }
            if (p.mandatory.five_gs_mobile_identity_value != nullptr &&
                p.mandatory.five_gs_mobile_identity_value_octet_count >= 1U) {
                pushFiveGsMobileIdentityOccurrence(
                    pdu, p.mandatory.five_gs_mobile_identity_value,
                    p.mandatory.five_gs_mobile_identity_value_octet_count, layer,
                    "5GS_mobile_identity (Registration request mandatory)",
                    NasMobileIdentifierWireFormat::FiveGsMobileIdentityValue, next_occurrence_id, out);
            }
            std::size_t i = p.mandatory.mandatory_total_octets;
            while (i < n) {
                const std::uint8_t b = ie[i];
                if (registrationRequestOptionalIsTlvE(b)) {
                    if (i + 3U > n) {
                        break;
                    }
                    const std::uint16_t vlen = static_cast<std::uint16_t>(
                        (static_cast<unsigned>(ie[i + 1]) << 8U) | static_cast<unsigned>(ie[i + 2]));
                    const std::size_t chunk = 3U + static_cast<std::size_t>(vlen);
                    if (i + chunk > n || i + chunk < i) {
                        break;
                    }
                    const std::uint8_t* vptr = ie + i + 3U;
                    if (b == 0x77U) {
                        pushFiveGsMobileIdentityOccurrence(pdu, vptr, static_cast<std::size_t>(vlen), layer,
                                                           "5GS_mobile_identity (optional TLV-E IEI 0x77)",
                                                           NasMobileIdentifierWireFormat::FiveGsMobileIdentityValue,
                                                           next_occurrence_id, out);
                    } else if (b == NASHelperNGAP::kIeiNasMessageContainer) {
                        const std::size_t voff = static_cast<std::size_t>(vptr - pdu.data());
                        NASHelperNGAP empty_nested{};
                        const std::string nested_layer = layer + " / NAS_message_container (IEI 0x71)";
                        enumerateSlice(pdu, voff, static_cast<std::size_t>(vlen), empty_nested, false, nested_layer,
                                       next_occurrence_id, out);
                    }
                    i += chunk;
                    continue;
                }
                if (registrationRequestOptionalIsTlv(b)) {
                    if (i + 2U > n) {
                        break;
                    }
                    const std::uint8_t l = ie[i + 1];
                    const std::size_t chunk = 2U + static_cast<std::size_t>(l);
                    if (i + chunk > n || i + chunk < i) {
                        break;
                    }
                    i += chunk;
                    continue;
                }
                if (registrationRequestOptionalTv1HighNibble(b)) {
                    i += 1U;
                    continue;
                }
                break;
            }
            break;
        }
        case NASHelperNGAP::k5gmmMessageTypeRegistrationAccept: {
            NASHelperNGAP::RegistrationAcceptInformationElementsParse p{};
            if (!NASHelperNGAP::tryParseRegistrationAcceptInformationElements(ie, n, p)) {
                break;
            }
            std::size_t i = p.mandatory.mandatory_total_octets;
            while (i < n) {
                const std::uint8_t b = ie[i];
                if (registrationAcceptOptionalIsTlvE(b)) {
                    if (i + 3U > n) {
                        break;
                    }
                    const std::uint16_t vlen = static_cast<std::uint16_t>(
                        (static_cast<unsigned>(ie[i + 1]) << 8U) | static_cast<unsigned>(ie[i + 2]));
                    const std::size_t chunk = 3U + static_cast<std::size_t>(vlen);
                    if (i + chunk > n || i + chunk < i) {
                        break;
                    }
                    if (b == 0x77U) {
                        pushFiveGsMobileIdentityOccurrence(pdu, ie + i + 3U, static_cast<std::size_t>(vlen), layer,
                                                           "5GS_mobile_identity (Registration accept TLV-E IEI 0x77)",
                                                           NasMobileIdentifierWireFormat::FiveGsMobileIdentityValue,
                                                           next_occurrence_id, out);
                    }
                    i += chunk;
                    continue;
                }
                if (registrationAcceptOptionalIsTlv(b)) {
                    if (i + 2U > n) {
                        break;
                    }
                    const std::uint8_t l = ie[i + 1];
                    const std::size_t chunk = 2U + static_cast<std::size_t>(l);
                    if (i + chunk > n || i + chunk < i) {
                        break;
                    }
                    i += chunk;
                    continue;
                }
                if (registrationAcceptOptionalTv1HighNibble(b)) {
                    i += 1U;
                    continue;
                }
                break;
            }
            break;
        }
        case NASHelperNGAP::k5gmmMessageTypeDeregistrationRequestUeOriginating: {
            NASHelperNGAP::DeregistrationRequestUeOriginatingInformationElementsParse p{};
            if (!NASHelperNGAP::tryParseDeregistrationRequestUeOriginatingInformationElements(ie, n, p)) {
                break;
            }
            if (p.mandatory.five_gs_mobile_identity_value != nullptr &&
                p.mandatory.five_gs_mobile_identity_value_octet_count >= 1U) {
                pushFiveGsMobileIdentityOccurrence(
                    pdu, p.mandatory.five_gs_mobile_identity_value,
                    p.mandatory.five_gs_mobile_identity_value_octet_count, layer,
                    "5GS_mobile_identity (Deregistration request mandatory)",
                    NasMobileIdentifierWireFormat::FiveGsMobileIdentityValue, next_occurrence_id, out);
            }
            std::size_t i = p.mandatory.mandatory_total_octets;
            while (i < n) {
                const std::uint8_t b = ie[i];
                if (b == 0x71U) {
                    if (i + 3U > n) {
                        break;
                    }
                    const std::uint16_t vlen = static_cast<std::uint16_t>(
                        (static_cast<unsigned>(ie[i + 1]) << 8U) | static_cast<unsigned>(ie[i + 2]));
                    const std::size_t chunk = 3U + static_cast<std::size_t>(vlen);
                    if (i + chunk > n || i + chunk < i) {
                        break;
                    }
                    const std::uint8_t* vptr = ie + i + 3U;
                    const std::size_t voff = static_cast<std::size_t>(vptr - pdu.data());
                    NASHelperNGAP empty_nested{};
                    const std::string nested_layer = layer + " / NAS_message_container (IEI 0x71)";
                    enumerateSlice(pdu, voff, static_cast<std::size_t>(vlen), empty_nested, false, nested_layer,
                                   next_occurrence_id, out);
                    i += chunk;
                    continue;
                }
                if (b == 0x3CU) {
                    if (i + 2U > n) {
                        break;
                    }
                    const std::uint8_t l = ie[i + 1];
                    const std::size_t chunk = 2U + static_cast<std::size_t>(l);
                    if (i + chunk > n || i + chunk < i) {
                        break;
                    }
                    i += chunk;
                    continue;
                }
                break;
            }
            break;
        }
        case NASHelperNGAP::k5gmmMessageTypeServiceRequest: {
            NASHelperNGAP::ServiceRequestInformationElementsParse p{};
            if (!NASHelperNGAP::tryParseServiceRequestInformationElements(ie, n, p)) {
                break;
            }
            if (p.mandatory.five_g_s_tmsi_value != nullptr && p.mandatory.five_g_s_tmsi_value_octet_count > 0U) {
                pushFiveGsMobileIdentityOccurrence(pdu, p.mandatory.five_g_s_tmsi_value,
                                                   p.mandatory.five_g_s_tmsi_value_octet_count, layer,
                                                   "5G-S-TMSI (Service request mandatory)",
                                                   NasMobileIdentifierWireFormat::FiveGsServiceRequestStmsiValue,
                                                   next_occurrence_id, out);
            }
            break;
        }
        case NASHelperNGAP::k5gmmMessageTypeIdentityResponse: {
            NASHelperNGAP::IdentityResponseInformationElementsParse p{};
            if (!NASHelperNGAP::tryParseIdentityResponseInformationElements(ie, n, p)) {
                break;
            }
            if (p.mobile_identity_value != nullptr && p.mobile_identity_value_octet_count >= 1U) {
                pushFiveGsMobileIdentityOccurrence(pdu, p.mobile_identity_value,
                                                   p.mobile_identity_value_octet_count, layer,
                                                   "5GS_mobile_identity (Identity response mandatory)",
                                                   NasMobileIdentifierWireFormat::FiveGsMobileIdentityValue,
                                                   next_occurrence_id, out);
            }
            break;
        }
        case NASHelperNGAP::k5gmmMessageTypeSecurityModeComplete: {
            NASHelperNGAP::SecurityModeCompleteInformationElementsParse p{};
            if (!NASHelperNGAP::tryParseSecurityModeCompleteInformationElements(ie, n, p)) {
                break;
            }
            const auto smc_optional_is_tlv_e = [](std::uint8_t x) -> bool {
                return x == 0x77U || x == 0x71U || x == 0x78U;
            };
            std::size_t i = 0U;
            while (i < n) {
                const std::uint8_t b = ie[i];
                if (!smc_optional_is_tlv_e(b)) {
                    break;
                }
                if (i + 3U > n) {
                    break;
                }
                const std::uint16_t vlen = static_cast<std::uint16_t>(
                    (static_cast<unsigned>(ie[i + 1]) << 8U) | static_cast<unsigned>(ie[i + 2]));
                const std::size_t chunk = 3U + static_cast<std::size_t>(vlen);
                if (i + chunk > n || i + chunk < i) {
                    break;
                }
                const std::uint8_t* vptr = ie + i + 3U;
                if (b == 0x77U || b == 0x78U) {
                    if (vlen > 0U) {
                        const std::string f =
                            (b == 0x77U) ? "5GS_mobile_identity (Security mode complete TLV-E IEI 0x77)"
                                         : "5GS_mobile_identity (Security mode complete TLV-E IEI 0x78)";
                        pushFiveGsMobileIdentityOccurrence(pdu, vptr, static_cast<std::size_t>(vlen), layer, f,
                                                           NasMobileIdentifierWireFormat::FiveGsMobileIdentityValue,
                                                           next_occurrence_id, out);
                    }
                } else if (b == NASHelperNGAP::kIeiNasMessageContainer) {
                    NASHelperNGAP::ContainedNasPduParse nested{};
                    if (NASHelperNGAP::tryParseNasMessageContainerValueWithEmptyContext(
                            vptr, static_cast<std::size_t>(vlen), nested) &&
                        nested.kind == NASHelperNGAP::ContainedNasPduKind::Plain) {
                        const std::string nested_layer = layer + " / NAS_message_container (IEI 0x71)";
                        appendPlain5gmmOccurrences(pdu, nested.plain, nested_layer, next_occurrence_id, out);
                    }
                }
                i += chunk;
            }
            break;
        }
        default:
            break;
    }
}

}  // namespace

std::vector<NasMobileIdentifierOccurrence> NASHelperNGAP::enumerateMobileIdentifiers(
    std::vector<std::uint8_t>& pdu,
    std::optional<NasSecurityContextNullEncryptionIndicator> null_cipher_hint) {
    if (null_cipher_hint.has_value()) {
        applyCallerNullEncryptionHint(*null_cipher_hint);
    }

    std::vector<NasMobileIdentifierOccurrence> out;
    std::uint64_t next_id = 0U;
    if (pdu.empty()) {
        return out;
    }

    PlainNasPrefix plain{};
    if (tryParsePlainNasPrefix(pdu.data(), pdu.size(), plain, false)) {
        appendPlain5gmmOccurrences(pdu, plain, "plain NAS", next_id, out);
        return out;
    }

    SecurityProtectedNasEnvelope sec{};
    if (tryParseSecurityProtectedNasEnvelope(pdu.data(), pdu.size(), sec)) {
        const std::size_t inner_off = static_cast<std::size_t>(sec.inner_nas_octets - pdu.data());
        NASHelperNGAP empty{};
        enumerateSlice(pdu, inner_off, sec.inner_nas_octet_count, empty, true, "inner plain NAS", next_id, out);
        return out;
    }

    NASHelperNGAP empty_top{};
    if (empty_top.tryParseSecurityProtectedNasEnvelope(pdu.data(), pdu.size(), sec)) {
        const std::size_t inner_off = static_cast<std::size_t>(sec.inner_nas_octets - pdu.data());
        NASHelperNGAP empty_inner{};
        enumerateSlice(pdu, inner_off, sec.inner_nas_octet_count, empty_inner, true, "inner plain NAS", next_id, out);
    }

    return out;
}
