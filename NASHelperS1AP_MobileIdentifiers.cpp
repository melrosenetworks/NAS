#include "NASHelperS1AP.hpp"

#include <string>
#include <utility>

namespace {

void pushEpsMobileIdentityOccurrence(const std::vector<std::uint8_t>& pdu,
                                     const std::uint8_t* value,
                                     std::size_t value_octet_count,
                                     std::string layer,
                                     std::string field,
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
    NasMobileIdentifierOccurrence o;
    o.occurrence_id = next_occurrence_id++;
    o.offset = static_cast<std::size_t>(value - base);
    o.length = value_octet_count;
    o.semantic.layer = std::move(layer);
    o.semantic.field = std::move(field);
    const std::uint8_t t = static_cast<std::uint8_t>(value[0] & 0x07U);
    o.kind = nas_mobile_identifier::epsKindFromFirstValueOctet(value[0]);
    o.encoding.wire_format = NasMobileIdentifierWireFormat::EpsMobileIdentityValue;
    o.encoding.type_of_identity = t;
    o.encoding.odd_number_of_digits = (value[0] & 0x08U) != 0U;
    o.encoding.suci_scheme_id = 255;
    o.decoded_digits = nas_mobile_identifier::decodeEpsMobileIdentityDigits(value, value_octet_count);
    out.push_back(std::move(o));
}

/// Same TLV scan order as @c rewriteEmmSecurityModeCompleteMobileIdentities (TS 24.301 §8.2.21.1).
void enumerateSecurityModeCompleteLikeRewrite(const std::vector<std::uint8_t>& pdu,
                                                const std::uint8_t* ie,
                                                std::size_t n,
                                                const std::string& layer,
                                                std::uint64_t& next_occurrence_id,
                                                std::vector<NasMobileIdentifierOccurrence>& out) {
    if (ie == nullptr || n == 0U) {
        return;
    }
    std::size_t i = 0U;
    while (i < n) {
        const std::uint8_t b = ie[i];
        if (b == 0x23U) {
            if (i + 11U <= n && ie[i + 1U] == 9U) {
                pushEpsMobileIdentityOccurrence(
                    pdu, ie + i + 2U, 9U, layer,
                    "EPS_mobile_identity (Security mode complete optional IEI 0x23)", next_occurrence_id, out);
                i += 11U;
                continue;
            }
            break;
        }
        if (b == 0x79U) {
            if (i + 3U > n) {
                break;
            }
            const std::uint16_t vlen = static_cast<std::uint16_t>(
                (static_cast<unsigned>(ie[i + 1U]) << 8U) | static_cast<unsigned>(ie[i + 2U]));
            const std::size_t chunk = 3U + static_cast<std::size_t>(vlen);
            if (chunk < 3U || i + chunk > n || i + chunk < i) {
                break;
            }
            i += chunk;
            continue;
        }
        if (b == 0x66U) {
            if (i + 2U > n) {
                break;
            }
            const std::uint8_t l = ie[i + 1U];
            if (l == 0U || i + 2U + static_cast<std::size_t>(l) > n) {
                break;
            }
            i += 2U + static_cast<std::size_t>(l);
            continue;
        }
        if (b == 0x67U) {
            if (i + 8U > n || ie[i + 1U] != 6U) {
                break;
            }
            i += 8U;
            continue;
        }
        break;
    }
}

void enumeratePlainEmmFromPrefix(const std::vector<std::uint8_t>& pdu,
                                 const NASHelperS1AP::PlainNasPrefix& plain,
                                 const std::string& layer,
                                 std::uint64_t& next_occurrence_id,
                                 std::vector<NasMobileIdentifierOccurrence>& out) {
    if (!NASHelperS1AP::isEpsMobilityManagementNas(plain.extended_protocol_discriminator)) {
        return;
    }
    if (NASHelperS1AP::collectMobileIdentifierLabels(plain).empty()) {
        return;
    }

    const std::uint8_t* ie = plain.information_elements;
    const std::size_t n = plain.information_element_octet_count;

    if (plain.message_type == NASHelperS1AP::kEmmMessageTypeSecurityModeComplete) {
        if (ie != nullptr) {
            enumerateSecurityModeCompleteLikeRewrite(pdu, ie, n, layer, next_occurrence_id, out);
        }
        return;
    }

    if (ie == nullptr) {
        return;
    }

    if (plain.message_type == NASHelperS1AP::kEmmMessageTypeAttachRequest) {
        NASHelperS1AP::AttachRequestInformationElementsParse ar{};
        if (NASHelperS1AP::tryParseAttachRequestInformationElements(ie, n, ar) && ar.ok) {
            pushEpsMobileIdentityOccurrence(pdu, ar.mandatory.eps_mobile_identity_value,
                                            ar.mandatory.eps_mobile_identity_value_octet_count, layer,
                                            "EPS_mobile_identity (Attach request mandatory)", next_occurrence_id, out);
            for (const auto& o : ar.optionals) {
                if (o.encoding == NASHelperS1AP::AttachRequestOptionalInformationElement::Encoding::Tlv &&
                    o.iei == 0x50U && !o.value.empty()) {
                    pushEpsMobileIdentityOccurrence(pdu, o.value.data(), o.value.size(), layer,
                                                      "EPS_mobile_identity (Attach request optional IEI 0x50)",
                                                      next_occurrence_id, out);
                }
            }
            return;
        }
        if (n < 2U) {
            return;
        }
        const std::uint8_t len = ie[1];
        if (len == 0U || 2U + static_cast<std::size_t>(len) > n) {
            return;
        }
        pushEpsMobileIdentityOccurrence(pdu, ie + 2U, static_cast<std::size_t>(len), layer,
                                        "EPS_mobile_identity (Attach request, heuristic LV)", next_occurrence_id, out);
        return;
    }

    if (plain.message_type == NASHelperS1AP::kEmmMessageTypeAttachAccept) {
        NASHelperS1AP::AttachAcceptInformationElementsParse aa{};
        if (NASHelperS1AP::tryParseAttachAcceptInformationElements(ie, n, aa) && aa.ok) {
            for (const auto& opt : aa.optionals) {
                if (opt.encoding == NASHelperS1AP::AttachAcceptOptionalInformationElement::Encoding::Tlv &&
                    opt.iei == 0x50U && !opt.value.empty()) {
                    pushEpsMobileIdentityOccurrence(pdu, opt.value.data(), opt.value.size(), layer,
                                                    "EPS_mobile_identity (Attach accept optional IEI 0x50)",
                                                    next_occurrence_id, out);
                }
            }
        }
        return;
    }

    if (plain.message_type == NASHelperS1AP::kEmmMessageTypeDetachRequest) {
        NASHelperS1AP::DetachRequestInformationElementsParse dr{};
        if (NASHelperS1AP::tryParseDetachRequestInformationElements(ie, n, dr) && dr.ok) {
            pushEpsMobileIdentityOccurrence(pdu, dr.mandatory.eps_mobile_identity_value,
                                            dr.mandatory.eps_mobile_identity_value_octet_count, layer,
                                            "EPS_mobile_identity (Detach request mandatory)", next_occurrence_id, out);
            return;
        }
        if (n < 2U) {
            return;
        }
        const std::uint8_t len = ie[1];
        if (len == 0U || 2U + static_cast<std::size_t>(len) > n) {
            return;
        }
        pushEpsMobileIdentityOccurrence(pdu, ie + 2U, static_cast<std::size_t>(len), layer,
                                        "EPS_mobile_identity (Detach request, heuristic LV)", next_occurrence_id, out);
        return;
    }

    if (plain.message_type == NASHelperS1AP::kEmmMessageTypeIdentityResponse) {
        NASHelperS1AP::IdentityResponseInformationElementsParse idr{};
        if (NASHelperS1AP::tryParseIdentityResponseInformationElements(ie, n, idr) && idr.ok) {
            pushEpsMobileIdentityOccurrence(pdu, idr.mobile_identity_value, idr.mobile_identity_value_octet_count,
                                            layer, "EPS_mobile_identity (Identity response mandatory)",
                                            next_occurrence_id, out);
            return;
        }
        if (n < 1U) {
            return;
        }
        const std::uint8_t len = ie[0];
        if (len == 0U || 1U + static_cast<std::size_t>(len) > n) {
            return;
        }
        pushEpsMobileIdentityOccurrence(pdu, ie + 1U, static_cast<std::size_t>(len), layer,
                                        "EPS_mobile_identity (Identity response, heuristic LV)", next_occurrence_id,
                                        out);
        return;
    }

    if (plain.message_type == NASHelperS1AP::kEmmMessageTypeGutiReallocationCommand) {
        NASHelperS1AP::GutiReallocationCommandInformationElementsParse gr{};
        if (NASHelperS1AP::tryParseGutiReallocationCommandInformationElements(ie, n, gr) && gr.ok) {
            pushEpsMobileIdentityOccurrence(pdu, gr.mandatory.guti_eps_mobile_identity_value,
                                            gr.mandatory.guti_eps_mobile_identity_value_octet_count, layer,
                                            "EPS_mobile_identity (GUTI reallocation command mandatory)",
                                            next_occurrence_id, out);
            return;
        }
        if (n < 2U) {
            return;
        }
        const std::uint8_t len = ie[0];
        if (len == 0U || 1U + static_cast<std::size_t>(len) > n) {
            return;
        }
        pushEpsMobileIdentityOccurrence(pdu, ie + 1U, static_cast<std::size_t>(len), layer,
                                        "EPS_mobile_identity (GUTI realloc, heuristic LV)", next_occurrence_id, out);
        return;
    }

    if (plain.message_type == NASHelperS1AP::kEmmMessageTypeTrackingAreaUpdateRequest) {
        NASHelperS1AP::TrackingAreaUpdateRequestInformationElementsParse tau{};
        if (NASHelperS1AP::tryParseTrackingAreaUpdateRequestInformationElements(ie, n, tau) && tau.ok) {
            pushEpsMobileIdentityOccurrence(pdu, tau.mandatory.old_guti_eps_mobile_identity_value,
                                            tau.mandatory.old_guti_eps_mobile_identity_value_octet_count, layer,
                                            "EPS_mobile_identity (TAU request Old GUTI mandatory)",
                                            next_occurrence_id, out);
            for (const auto& opt : tau.optionals) {
                if (opt.encoding == NASHelperS1AP::TrackingAreaUpdateRequestOptionalInformationElement::Encoding::Tlv &&
                    opt.iei == 0x50U && !opt.value.empty()) {
                    pushEpsMobileIdentityOccurrence(pdu, opt.value.data(), opt.value.size(), layer,
                                                    "EPS_mobile_identity (TAU request optional IEI 0x50)",
                                                    next_occurrence_id, out);
                }
            }
            return;
        }
        if (n < 1U + NASHelperS1AP::TrackingAreaUpdateRequestMandatoryFields::kOldGutiLvTotalOctets) {
            return;
        }
        const std::uint8_t gutiLen = ie[1];
        if (gutiLen + 1U != NASHelperS1AP::TrackingAreaUpdateRequestMandatoryFields::kOldGutiLvTotalOctets) {
            return;
        }
        pushEpsMobileIdentityOccurrence(pdu, ie + 2U, static_cast<std::size_t>(gutiLen), layer,
                                        "EPS_mobile_identity (TAU request, heuristic Old GUTI LV)",
                                        next_occurrence_id, out);
        return;
    }

    if (plain.message_type == NASHelperS1AP::kEmmMessageTypeTrackingAreaUpdateAccept) {
        NASHelperS1AP::TrackingAreaUpdateAcceptInformationElementsParse tau{};
        if (NASHelperS1AP::tryParseTrackingAreaUpdateAcceptInformationElements(ie, n, tau) && tau.ok) {
            for (const auto& opt : tau.optionals) {
                if (opt.encoding == NASHelperS1AP::TrackingAreaUpdateAcceptOptionalInformationElement::Encoding::Tlv &&
                    opt.iei == 0x50U && !opt.value.empty()) {
                    pushEpsMobileIdentityOccurrence(pdu, opt.value.data(), opt.value.size(), layer,
                                                    "EPS_mobile_identity (TAU accept optional IEI 0x50)",
                                                    next_occurrence_id, out);
                }
            }
        }
    }
}

void enumerateSlice(std::vector<std::uint8_t>& pdu,
                    std::size_t off,
                    std::size_t len,
                    NASHelperS1AP& sec_for_protected_pdu,
                    bool inner_ciphered_plain_layout,
                    const std::string& layer,
                    std::uint64_t& next_occurrence_id,
                    std::vector<NasMobileIdentifierOccurrence>& out) {
    if (off > pdu.size() || len > pdu.size() - off) {
        return;
    }
    std::uint8_t* const slice = pdu.data() + off;

    NASHelperS1AP::PlainNasPrefix plain{};
    if (NASHelperS1AP::tryParsePlainNasPrefix(slice, len, plain, inner_ciphered_plain_layout)) {
        enumeratePlainEmmFromPrefix(pdu, plain, layer, next_occurrence_id, out);
        return;
    }

    NASHelperS1AP::SecurityProtectedNasEnvelope sec{};
    if (sec_for_protected_pdu.tryParseSecurityProtectedNasEnvelope(slice, len, sec)) {
        const std::size_t inner_off = static_cast<std::size_t>(sec.inner_nas_octets - pdu.data());
        NASHelperS1AP empty{};
        enumerateSlice(pdu, inner_off, sec.inner_nas_octet_count, empty, true, layer, next_occurrence_id, out);
    }
}

}  // namespace

std::vector<NasMobileIdentifierOccurrence> NASHelperS1AP::enumerateMobileIdentifiers(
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
        enumeratePlainEmmFromPrefix(pdu, plain, "plain NAS", next_id, out);
        return out;
    }

    SecurityProtectedNasEnvelope sec{};
    if (tryParseSecurityProtectedNasEnvelope(pdu.data(), pdu.size(), sec)) {
        const std::size_t inner_off = static_cast<std::size_t>(sec.inner_nas_octets - pdu.data());
        NASHelperS1AP empty{};
        enumerateSlice(pdu, inner_off, sec.inner_nas_octet_count, empty, true, "inner plain NAS", next_id, out);
        return out;
    }

    NASHelperS1AP empty_top{};
    if (empty_top.tryParseSecurityProtectedNasEnvelope(pdu.data(), pdu.size(), sec)) {
        const std::size_t inner_off = static_cast<std::size_t>(sec.inner_nas_octets - pdu.data());
        NASHelperS1AP empty_inner{};
        enumerateSlice(pdu, inner_off, sec.inner_nas_octet_count, empty_inner, true, "inner plain NAS", next_id, out);
    }

    return out;
}
