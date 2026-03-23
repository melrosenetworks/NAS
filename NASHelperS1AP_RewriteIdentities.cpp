#include "NASHelperS1AP.hpp"

#include <algorithm>
#include <cstddef>
#include <vector>

namespace {

bool fillRange(std::vector<std::uint8_t>& pdu,
               const std::uint8_t* begin,
               std::size_t len,
               std::uint8_t fill,
               std::size_t& totalWritten) {
    if (begin == nullptr || len == 0U) {
        return false;
    }
    const std::uint8_t* const base = pdu.data();
    const std::uint8_t* const end = base + pdu.size();
    if (begin < base || begin + len > end) {
        return false;
    }
    const std::size_t off = static_cast<std::size_t>(begin - base);
    std::fill(pdu.begin() + static_cast<std::ptrdiff_t>(off),
              pdu.begin() + static_cast<std::ptrdiff_t>(off + len), fill);
    totalWritten += len;
    return true;
}

/// TS 24.301 9.9.3.12 EPS mobile identity value: redact subscriber fields while keeping a valid first-octet layout.
/// - Types @c 1 (IMSI), @c 2 (IMEI), @c 3 (IMEISV), and reserved @c 0: figure 9.9.3.12.2 — preserve bits 4–1 (odd/even
///   indication + type of identity); set bits 8–5 to @c 1111 (BCD filler / redacted first digit nibble).
/// - Types @c 4 (TMSI…), @c 5 (TMGI), @c 6 (GUTI), @c 7 (no identity): table 9.9.3.12.1 — bits 8–5 = @c 1111, bit 4 = @c 0,
///   bits 3–1 = type; first octet becomes @c 0xF0 | type (independent of @p fill, which must not replace the high nibble).
/// Remaining value octets are filled with @p fill (opaque payload / further BCD octets). For GUTI, if octet 3 of the
/// value (PLMN octet 2) had bits 8–5 = @c 1111 (2-digit MNC), that high nibble is restored after fill so table 9.9.3.12.1
/// padding is preserved.
bool fillEpsMobileIdentityValue(std::vector<std::uint8_t>& pdu,
                                const std::uint8_t* valueBegin,
                                std::size_t valueLen,
                                std::uint8_t fill,
                                std::size_t& totalWritten) {
    if (valueBegin == nullptr || valueLen == 0U) {
        return false;
    }
    const std::uint8_t* const base = pdu.data();
    const std::uint8_t* const end = base + pdu.size();
    if (valueBegin < base || valueBegin + valueLen > end) {
        return false;
    }
    const std::size_t firstOff = static_cast<std::size_t>(valueBegin - base);
    const std::uint8_t orig0 = pdu[firstOff];
    const std::uint8_t type = NASHelperS1AP::epsMobileIdentityTypeOfIdentityFromFirstValueOctet(orig0);
    std::uint8_t new0 = orig0;
    switch (type) {
        case 4:
        case 5:
        case 6:
        case 7:
            new0 = static_cast<std::uint8_t>(0xF0U | (type & 0x07U));
            break;
        default:
            // Types 0–3: BCD-style first octet (figure 9.9.3.12.2); reserved 0 keeps bits 4–1 from the PDU.
            new0 = static_cast<std::uint8_t>((orig0 & 0x0FU) | 0xF0U);
            break;
    }
    if (new0 != orig0) {
        pdu[firstOff] = new0;
        totalWritten += 1U;
    }
    if (valueLen <= 1U) {
        return true;
    }
    const bool gutiRestoreTwoDigitMncHighNibble =
        (type == 6U) && (valueLen >= 3U) &&
        ((((valueBegin[2] >> 4) & 0x0FU) == 0x0FU));
    if (!fillRange(pdu, valueBegin + 1U, valueLen - 1U, fill, totalWritten)) {
        return false;
    }
    if (gutiRestoreTwoDigitMncHighNibble) {
        const std::size_t plmnMidOff = static_cast<std::size_t>((valueBegin + 2U) - base);
        pdu[plmnMidOff] = static_cast<std::uint8_t>((pdu[plmnMidOff] & 0x0FU) | 0xF0U);
    }
    return true;
}

/// One leading octet (combined half-octet IEs) then EPS mobile identity LV (TS 24.301 Attach / Detach request).
void rewriteLeadingOctetThenEpsMobileIdentityLv(std::vector<std::uint8_t>& pdu,
                                                const std::uint8_t* ie,
                                                std::size_t n,
                                                std::uint8_t fill,
                                                std::size_t& totalWritten) {
    if (ie == nullptr || n < 2U) {
        return;
    }
    const std::uint8_t len = ie[1];
    if (len == 0U || 2U + static_cast<std::size_t>(len) > n) {
        return;
    }
    fillEpsMobileIdentityValue(pdu, ie + 2U, static_cast<std::size_t>(len), fill, totalWritten);
}

/// TS 24.301 type 1 TV: IEI in bits 8–5; table 8.2.4 optional half-octet tags (matches @c NASHelperS1AP_AttachRequest.cpp).
bool isAttachRequestHalfOctetType1TvRewrite(std::uint8_t b) {
    const unsigned h = b >> 4U;
    return h == 9U || h == 0xCU || h == 0xDU || h == 0xEU || h == 0xFU;
}

/// Optional IE walk after mandatory (must match @c NASHelperS1AP_AttachRequest.cpp).
void rewriteAttachRequestOptionals(std::vector<std::uint8_t>& pdu,
                                   const std::uint8_t* ie,
                                   std::size_t n,
                                   std::size_t i,
                                   std::uint8_t fill,
                                   std::size_t& totalWritten) {
    while (i < n) {
        const std::uint8_t b = ie[i];
        bool consumed = false;

        switch (b) {
            case 0x19U:
                if (i + 4U <= n && ie[i] == 0x19U) {
                    i += 4U;
                    consumed = true;
                }
                break;
            case 0x50U:
                if (i + 2U <= n && ie[i] == 0x50U) {
                    const std::uint8_t len = ie[i + 1];
                    if (len != 0U && i + 2U + static_cast<std::size_t>(len) <= n) {
                        fillEpsMobileIdentityValue(pdu, ie + i + 2U, static_cast<std::size_t>(len), fill,
                                                   totalWritten);
                        i += 2U + static_cast<std::size_t>(len);
                        consumed = true;
                    }
                }
                break;
            case 0x52U:
                if (i + 6U <= n && ie[i] == 0x52U) {
                    i += 6U;
                    consumed = true;
                }
                break;
            case 0x5CU:
                if (i + 3U <= n && ie[i] == 0x5CU) {
                    i += 3U;
                    consumed = true;
                }
                break;
            case 0x31U:
            case 0x11U:
            case 0x20U:
            case 0x40U:
            case 0x5DU:
            case 0x10U:
            case 0x6AU:
            case 0x5EU:
            case 0x6EU:
            case 0x6FU:
            case 0x6DU:
            case 0x35U:
            case 0x36U:
            case 0x38U:
                if (i + 2U <= n && ie[i] == b) {
                    const std::uint8_t len = ie[i + 1];
                    if (i + 2U + static_cast<std::size_t>(len) <= n) {
                        i += 2U + static_cast<std::size_t>(len);
                        consumed = true;
                    }
                }
                break;
            case 0x13U:
                if (i + 6U <= n && ie[i] == 0x13U) {
                    i += 6U;
                    consumed = true;
                }
                break;
            case 0x17U:
                if (i + 2U <= n && ie[i] == 0x17U) {
                    i += 2U;
                    consumed = true;
                }
                break;
            default:
                break;
        }

        if (consumed) {
            continue;
        }
        if (isAttachRequestHalfOctetType1TvRewrite(b)) {
            i += 1U;
            continue;
        }
        break;
    }
}

void rewriteAttachRequestMobileIdentities(std::vector<std::uint8_t>& pdu,
                                          const std::uint8_t* ie,
                                          std::size_t n,
                                          std::uint8_t fill,
                                          std::size_t& totalWritten) {
    NASHelperS1AP::AttachRequestInformationElementsParse ar{};
    if (!NASHelperS1AP::tryParseAttachRequestInformationElements(ie, n, ar) || !ar.ok) {
        rewriteLeadingOctetThenEpsMobileIdentityLv(pdu, ie, n, fill, totalWritten);
        return;
    }
    fillEpsMobileIdentityValue(pdu, ar.mandatory.eps_mobile_identity_value,
                               ar.mandatory.eps_mobile_identity_value_octet_count, fill, totalWritten);
    rewriteAttachRequestOptionals(pdu, ie, n, ar.mandatory.mandatory_total_octets, fill, totalWritten);
}

bool isTrackingAreaUpdateRequestHalfOctetType1TvRewrite(std::uint8_t b) {
    const unsigned h = b >> 4U;
    return h >= 0x08U && h <= 0x0FU;
}

/// Optional IE walk (must match @c NASHelperS1AP_TrackingAreaUpdateRequest.cpp).
void rewriteTrackingAreaUpdateRequestOptionals(std::vector<std::uint8_t>& pdu,
                                               const std::uint8_t* ie,
                                               std::size_t n,
                                               std::size_t i,
                                               std::uint8_t fill,
                                               std::size_t& totalWritten) {
    while (i < n) {
        const std::uint8_t b = ie[i];
        bool consumed = false;

        switch (b) {
            case 0x19U:
                if (i + 4U <= n && ie[i] == 0x19U) {
                    i += 4U;
                    consumed = true;
                }
                break;
            case 0x50U:
                if (i + 13U <= n && ie[i] == 0x50U && ie[i + 1U] == 11U) {
                    fillEpsMobileIdentityValue(pdu, ie + i + 2U, 11U, fill, totalWritten);
                    i += 13U;
                    consumed = true;
                }
                break;
            case 0x55U:
                if (i + 5U <= n && ie[i] == 0x55U) {
                    i += 5U;
                    consumed = true;
                }
                break;
            case 0x58U:
                if (i + 2U <= n && ie[i] == 0x58U) {
                    const std::uint8_t len = ie[i + 1];
                    const std::size_t chunk = 2U + static_cast<std::size_t>(len);
                    if (chunk >= 4U && chunk <= 15U && i + chunk <= n) {
                        i += chunk;
                        consumed = true;
                    }
                }
                break;
            case 0x52U:
                if (i + 6U <= n && ie[i] == 0x52U) {
                    i += 6U;
                    consumed = true;
                }
                break;
            case 0x5CU:
                if (i + 3U <= n && ie[i] == 0x5CU) {
                    i += 3U;
                    consumed = true;
                }
                break;
            case 0x57U:
                if (i + 4U <= n && ie[i] == 0x57U && ie[i + 1U] == 2U) {
                    i += 4U;
                    consumed = true;
                }
                break;
            case 0x31U:
                if (i + 2U <= n && ie[i] == 0x31U) {
                    const std::uint8_t len = ie[i + 1];
                    const std::size_t chunk = 2U + static_cast<std::size_t>(len);
                    if (chunk >= 4U && chunk <= 10U && i + chunk <= n) {
                        i += chunk;
                        consumed = true;
                    }
                }
                break;
            case 0x13U:
                if (i + 6U <= n && ie[i] == 0x13U) {
                    i += 6U;
                    consumed = true;
                }
                break;
            case 0x11U:
                if (i + 5U <= n && ie[i] == 0x11U && ie[i + 1U] == 3U) {
                    i += 5U;
                    consumed = true;
                }
                break;
            case 0x20U:
                if (i + 2U <= n && ie[i] == 0x20U) {
                    const std::uint8_t len = ie[i + 1];
                    const std::size_t chunk = 2U + static_cast<std::size_t>(len);
                    if (chunk >= 2U && chunk <= 34U && i + chunk <= n) {
                        i += chunk;
                        consumed = true;
                    }
                }
                break;
            case 0x40U:
                if (i + 2U <= n && ie[i] == 0x40U) {
                    const std::uint8_t len = ie[i + 1];
                    const std::size_t chunk = 2U + static_cast<std::size_t>(len);
                    if (chunk >= 5U && chunk <= 257U && i + chunk <= n) {
                        i += chunk;
                        consumed = true;
                    }
                }
                break;
            case 0x5DU:
                if (i + 3U <= n && ie[i] == 0x5DU && ie[i + 1U] == 1U) {
                    i += 3U;
                    consumed = true;
                }
                break;
            case 0x10U:
                if (i + 4U <= n && ie[i] == 0x10U && ie[i + 1U] == 2U) {
                    i += 4U;
                    consumed = true;
                }
                break;
            case 0x6EU:
                if (i + 3U <= n && ie[i] == 0x6EU && ie[i + 1U] == 1U) {
                    i += 3U;
                    consumed = true;
                }
                break;
            case 0x6FU:
                if (i + 6U <= n && ie[i] == 0x6FU && ie[i + 1U] == 4U) {
                    i += 6U;
                    consumed = true;
                }
                break;
            case 0x6DU:
                if (i + 3U <= n && ie[i] == 0x6DU && ie[i + 1U] == 1U) {
                    i += 3U;
                    consumed = true;
                }
                break;
            case 0x17U:
                if (i + 2U <= n && ie[i] == 0x17U) {
                    i += 2U;
                    consumed = true;
                }
                break;
            case 0x32U:
                if (i + 2U <= n && ie[i] == 0x32U) {
                    const std::uint8_t len = ie[i + 1];
                    const std::size_t chunk = 2U + static_cast<std::size_t>(len);
                    if (chunk >= 3U && chunk <= 15U && i + chunk <= n) {
                        i += chunk;
                        consumed = true;
                    }
                }
                break;
            case 0x34U:
                if (i + 3U <= n && ie[i] == 0x34U && ie[i + 1U] == 1U) {
                    i += 3U;
                    consumed = true;
                }
                break;
            case 0x35U:
                if (i + 3U <= n && ie[i] == 0x35U && ie[i + 1U] == 1U) {
                    i += 3U;
                    consumed = true;
                }
                break;
            case 0x36U:
                if (i + 3U <= n && ie[i] == 0x36U && ie[i + 1U] == 1U) {
                    i += 3U;
                    consumed = true;
                }
                break;
            case 0x38U:
                if (i + 4U <= n && ie[i] == 0x38U && ie[i + 1U] == 2U) {
                    i += 4U;
                    consumed = true;
                }
                break;
            case 0x29U:
                if (i + 3U <= n && ie[i] == 0x29U && ie[i + 1U] == 1U) {
                    i += 3U;
                    consumed = true;
                }
                break;
            case 0x28U:
                if (i + 2U <= n && ie[i] == 0x28U) {
                    const std::uint8_t len = ie[i + 1];
                    const std::size_t chunk = 2U + static_cast<std::size_t>(len);
                    if (chunk >= 3U && chunk <= 5U && i + chunk <= n) {
                        i += chunk;
                        consumed = true;
                    }
                }
                break;
            case 0x30U:
                if (i + 2U <= n && ie[i] == 0x30U) {
                    const std::uint8_t len = ie[i + 1];
                    const std::size_t chunk = 2U + static_cast<std::size_t>(len);
                    if (chunk >= 3U && chunk <= 9U && i + chunk <= n) {
                        i += chunk;
                        consumed = true;
                    }
                }
                break;
            default:
                break;
        }

        if (consumed) {
            continue;
        }
        if (isTrackingAreaUpdateRequestHalfOctetType1TvRewrite(b)) {
            i += 1U;
            continue;
        }
        break;
    }
}

void rewriteTrackingAreaUpdateRequestMobileIdentities(std::vector<std::uint8_t>& pdu,
                                                      const std::uint8_t* ie,
                                                      std::size_t n,
                                                      std::uint8_t fill,
                                                      std::size_t& totalWritten) {
    NASHelperS1AP::TrackingAreaUpdateRequestInformationElementsParse tau{};
    if (!NASHelperS1AP::tryParseTrackingAreaUpdateRequestInformationElements(ie, n, tau) || !tau.ok) {
        rewriteLeadingOctetThenEpsMobileIdentityLv(pdu, ie, n, fill, totalWritten);
        return;
    }
    fillEpsMobileIdentityValue(pdu, tau.mandatory.old_guti_eps_mobile_identity_value,
                               tau.mandatory.old_guti_eps_mobile_identity_value_octet_count, fill, totalWritten);
    rewriteTrackingAreaUpdateRequestOptionals(pdu, ie, n, tau.mandatory.mandatory_total_octets, fill, totalWritten);
}

bool isTrackingAreaUpdateAcceptHalfOctetType1TvRewrite(std::uint8_t b) {
    const unsigned h = b >> 4U;
    return h == 0x0FU || h == 0x0EU || h == 0x0DU || h == 0x0CU || h == 0x0BU;
}

/// Optional IE walk (must match @c NASHelperS1AP_TrackingAreaUpdateAccept.cpp).
void rewriteTrackingAreaUpdateAcceptOptionals(std::vector<std::uint8_t>& pdu,
                                              const std::uint8_t* ie,
                                              std::size_t n,
                                              std::size_t i,
                                              std::uint8_t fill,
                                              std::size_t& totalWritten) {
    while (i < n) {
        const std::uint8_t b = ie[i];
        bool consumed = false;

        switch (b) {
            case 0x5AU:
                if (i + 2U <= n && ie[i] == 0x5AU) {
                    i += 2U;
                    consumed = true;
                }
                break;
            case 0x50U:
                if (i + 13U <= n && ie[i] == 0x50U && ie[i + 1U] == 11U) {
                    fillEpsMobileIdentityValue(pdu, ie + i + 2U, 11U, fill, totalWritten);
                    i += 13U;
                    consumed = true;
                }
                break;
            case 0x54U:
                if (i + 2U <= n && ie[i] == 0x54U) {
                    const std::uint8_t len = ie[i + 1];
                    const std::size_t chunk = 2U + static_cast<std::size_t>(len);
                    if (chunk >= 8U && chunk <= 98U && i + chunk <= n) {
                        i += chunk;
                        consumed = true;
                    }
                }
                break;
            case 0x57U:
                if (i + 4U <= n && ie[i] == 0x57U && ie[i + 1U] == 2U) {
                    i += 4U;
                    consumed = true;
                }
                break;
            case 0x13U:
                if (i + 6U <= n && ie[i] == 0x13U) {
                    i += 6U;
                    consumed = true;
                }
                break;
            case 0x23U:
                if (i + 2U <= n && ie[i] == 0x23U) {
                    const std::uint8_t len = ie[i + 1];
                    const std::size_t chunk = 2U + static_cast<std::size_t>(len);
                    if (chunk >= 7U && chunk <= 10U && i + chunk <= n) {
                        i += chunk;
                        consumed = true;
                    }
                }
                break;
            case 0x53U:
                if (i + 2U <= n && ie[i] == 0x53U) {
                    i += 2U;
                    consumed = true;
                }
                break;
            case 0x17U:
                if (i + 2U <= n && ie[i] == 0x17U) {
                    i += 2U;
                    consumed = true;
                }
                break;
            case 0x59U:
                if (i + 2U <= n && ie[i] == 0x59U) {
                    i += 2U;
                    consumed = true;
                }
                break;
            case 0x4AU:
                if (i + 2U <= n && ie[i] == 0x4AU) {
                    const std::uint8_t len = ie[i + 1];
                    const std::size_t chunk = 2U + static_cast<std::size_t>(len);
                    if (chunk >= 5U && chunk <= 47U && i + chunk <= n) {
                        i += chunk;
                        consumed = true;
                    }
                }
                break;
            case 0x34U:
                if (i + 2U <= n && ie[i] == 0x34U) {
                    const std::uint8_t len = ie[i + 1];
                    const std::size_t chunk = 2U + static_cast<std::size_t>(len);
                    if (chunk >= 5U && chunk <= 50U && i + chunk <= n) {
                        i += chunk;
                        consumed = true;
                    }
                }
                break;
            case 0x64U:
                if (i + 2U <= n && ie[i] == 0x64U) {
                    const std::uint8_t len = ie[i + 1];
                    const std::size_t chunk = 2U + static_cast<std::size_t>(len);
                    if (chunk >= 3U && chunk <= 5U && i + chunk <= n) {
                        i += chunk;
                        consumed = true;
                    }
                }
                break;
            case 0x5EU:
                if (i + 3U <= n && ie[i] == 0x5EU && ie[i + 1U] == 1U) {
                    i += 3U;
                    consumed = true;
                }
                break;
            case 0x6AU:
                if (i + 3U <= n && ie[i] == 0x6AU && ie[i + 1U] == 1U) {
                    i += 3U;
                    consumed = true;
                }
                break;
            case 0x6EU:
                if (i + 3U <= n && ie[i] == 0x6EU && ie[i + 1U] == 1U) {
                    i += 3U;
                    consumed = true;
                }
                break;
            case 0x68U:
                if (i + 4U <= n && ie[i] == 0x68U && ie[i + 1U] == 2U) {
                    i += 4U;
                    consumed = true;
                }
                break;
            case 0x65U:
                if (i + 4U <= n && ie[i] == 0x65U && ie[i + 1U] == 2U) {
                    i += 4U;
                    consumed = true;
                }
                break;
            case 0x6BU:
                if (i + 3U <= n && ie[i] == 0x6BU && ie[i + 1U] == 1U) {
                    i += 3U;
                    consumed = true;
                }
                break;
            case 0x6CU:
                if (i + 3U <= n && ie[i] == 0x6CU && ie[i + 1U] == 1U) {
                    i += 3U;
                    consumed = true;
                }
                break;
            case 0x35U:
                if (i + 3U <= n && ie[i] == 0x35U && ie[i + 1U] == 1U) {
                    i += 3U;
                    consumed = true;
                }
                break;
            case 0x36U:
                if (i + 3U <= n && ie[i] == 0x36U && ie[i + 1U] == 1U) {
                    i += 3U;
                    consumed = true;
                }
                break;
            case 0x37U:
                if (i + 3U <= n && ie[i] == 0x37U && ie[i + 1U] == 1U) {
                    i += 3U;
                    consumed = true;
                }
                break;
            case 0x38U:
                if (i + 4U <= n && ie[i] == 0x38U && ie[i + 1U] == 2U) {
                    i += 4U;
                    consumed = true;
                }
                break;
            case 0x39U:
                if (i + 3U <= n && ie[i] == 0x39U && ie[i + 1U] == 1U) {
                    i += 3U;
                    consumed = true;
                }
                break;
            case 0x1DU:
            case 0x1EU:
                if (i + 2U <= n && ie[i] == b) {
                    const std::uint8_t len = ie[i + 1];
                    const std::size_t chunk = 2U + static_cast<std::size_t>(len);
                    if (chunk >= 8U && chunk <= 98U && i + chunk <= n) {
                        i += chunk;
                        consumed = true;
                    }
                }
                break;
            case 0x1FU:
                if (i + 2U <= n && ie[i] == 0x1FU) {
                    const std::uint8_t len = ie[i + 1];
                    const std::size_t chunk = 2U + static_cast<std::size_t>(len);
                    if (chunk >= 3U && chunk <= 9U && i + chunk <= n) {
                        i += chunk;
                        consumed = true;
                    }
                }
                break;
            case 0x20U:
                if (i + 2U <= n && ie[i] == 0x20U) {
                    const std::uint8_t len = ie[i + 1];
                    const std::size_t chunk = 2U + static_cast<std::size_t>(len);
                    if (chunk >= 4U && chunk <= 5U && i + chunk <= n) {
                        i += chunk;
                        consumed = true;
                    }
                }
                break;
            case 0x21U:
                if (i + 2U <= n && ie[i] == 0x21U) {
                    const std::uint8_t len = ie[i + 1];
                    const std::size_t chunk = 2U + static_cast<std::size_t>(len);
                    if (chunk >= 3U && chunk <= 257U && i + chunk <= n) {
                        i += chunk;
                        consumed = true;
                    }
                }
                break;
            case 0x7AU:
                if (i + 3U <= n && ie[i] == 0x7AU) {
                    const std::uint16_t vlen = static_cast<std::uint16_t>(
                        (static_cast<unsigned>(ie[i + 1]) << 8U) | static_cast<unsigned>(ie[i + 2]));
                    const std::size_t chunk = 3U + static_cast<std::size_t>(vlen);
                    if (chunk >= 7U && i + chunk <= n && i + chunk >= i) {
                        i += chunk;
                        consumed = true;
                    }
                }
                break;
            default:
                break;
        }

        if (consumed) {
            continue;
        }
        if (isTrackingAreaUpdateAcceptHalfOctetType1TvRewrite(b)) {
            i += 1U;
            continue;
        }
        break;
    }
}

void rewriteTrackingAreaUpdateAcceptMobileIdentities(std::vector<std::uint8_t>& pdu,
                                                     const std::uint8_t* ie,
                                                     std::size_t n,
                                                     std::uint8_t fill,
                                                     std::size_t& totalWritten) {
    std::size_t i = NASHelperS1AP::TrackingAreaUpdateAcceptMandatoryFields::kMandatoryOctetsAfterMessageType;
    rewriteTrackingAreaUpdateAcceptOptionals(pdu, ie, n, i, fill, totalWritten);
}

bool isAttachAcceptHalfOctetType1TvRewrite(std::uint8_t b) {
    const unsigned h = b >> 4U;
    return h == 0x0FU || h == 0x0EU || h == 0x0DU || h == 0x0CU || h == 0x0BU;
}

/// Optional IE walk (must match @c NASHelperS1AP_AttachAccept.cpp).
void rewriteAttachAcceptOptionals(std::vector<std::uint8_t>& pdu,
                                  const std::uint8_t* ie,
                                  std::size_t n,
                                  std::size_t i,
                                  std::uint8_t fill,
                                  std::size_t& totalWritten) {
    while (i < n) {
        const std::uint8_t b = ie[i];
        bool consumed = false;

        switch (b) {
            case 0x5AU:
                if (i + 2U <= n && ie[i] == 0x5AU) {
                    i += 2U;
                    consumed = true;
                }
                break;
            case 0x50U:
                if (i + 13U <= n && ie[i] == 0x50U && ie[i + 1U] == 11U) {
                    fillEpsMobileIdentityValue(pdu, ie + i + 2U, 11U, fill, totalWritten);
                    i += 13U;
                    consumed = true;
                }
                break;
            case 0x54U:
                if (i + 2U <= n && ie[i] == 0x54U) {
                    const std::uint8_t len = ie[i + 1];
                    const std::size_t chunk = 2U + static_cast<std::size_t>(len);
                    if (chunk >= 8U && chunk <= 98U && i + chunk <= n) {
                        i += chunk;
                        consumed = true;
                    }
                }
                break;
            case 0x57U:
                if (i + 4U <= n && ie[i] == 0x57U && ie[i + 1U] == 2U) {
                    i += 4U;
                    consumed = true;
                }
                break;
            case 0x13U:
                if (i + 6U <= n && ie[i] == 0x13U) {
                    i += 6U;
                    consumed = true;
                }
                break;
            case 0x23U:
                if (i + 2U <= n && ie[i] == 0x23U) {
                    const std::uint8_t len = ie[i + 1];
                    const std::size_t chunk = 2U + static_cast<std::size_t>(len);
                    if (chunk >= 7U && chunk <= 10U && i + chunk <= n) {
                        i += chunk;
                        consumed = true;
                    }
                }
                break;
            case 0x53U:
                if (i + 2U <= n && ie[i] == 0x53U) {
                    i += 2U;
                    consumed = true;
                }
                break;
            case 0x17U:
                if (i + 2U <= n && ie[i] == 0x17U) {
                    i += 2U;
                    consumed = true;
                }
                break;
            case 0x59U:
                if (i + 2U <= n && ie[i] == 0x59U) {
                    i += 2U;
                    consumed = true;
                }
                break;
            case 0x4AU:
                if (i + 2U <= n && ie[i] == 0x4AU) {
                    const std::uint8_t len = ie[i + 1];
                    const std::size_t chunk = 2U + static_cast<std::size_t>(len);
                    if (chunk >= 5U && chunk <= 47U && i + chunk <= n) {
                        i += chunk;
                        consumed = true;
                    }
                }
                break;
            case 0x34U:
                if (i + 2U <= n && ie[i] == 0x34U) {
                    const std::uint8_t len = ie[i + 1];
                    const std::size_t chunk = 2U + static_cast<std::size_t>(len);
                    if (chunk >= 5U && chunk <= 50U && i + chunk <= n) {
                        i += chunk;
                        consumed = true;
                    }
                }
                break;
            case 0x64U:
                if (i + 2U <= n && ie[i] == 0x64U) {
                    const std::uint8_t len = ie[i + 1];
                    const std::size_t chunk = 2U + static_cast<std::size_t>(len);
                    if (chunk >= 3U && chunk <= 5U && i + chunk <= n) {
                        i += chunk;
                        consumed = true;
                    }
                }
                break;
            case 0x5EU:
                if (i + 3U <= n && ie[i] == 0x5EU && ie[i + 1U] == 1U) {
                    i += 3U;
                    consumed = true;
                }
                break;
            case 0x6AU:
                if (i + 3U <= n && ie[i] == 0x6AU && ie[i + 1U] == 1U) {
                    i += 3U;
                    consumed = true;
                }
                break;
            case 0x6EU:
                if (i + 3U <= n && ie[i] == 0x6EU && ie[i + 1U] == 1U) {
                    i += 3U;
                    consumed = true;
                }
                break;
            case 0x68U:
                if (i + 4U <= n && ie[i] == 0x68U && ie[i + 1U] == 2U) {
                    i += 4U;
                    consumed = true;
                }
                break;
            case 0x65U:
                if (i + 4U <= n && ie[i] == 0x65U && ie[i + 1U] == 2U) {
                    i += 4U;
                    consumed = true;
                }
                break;
            case 0x6BU:
                if (i + 3U <= n && ie[i] == 0x6BU && ie[i + 1U] == 1U) {
                    i += 3U;
                    consumed = true;
                }
                break;
            case 0x6CU:
                if (i + 3U <= n && ie[i] == 0x6CU && ie[i + 1U] == 1U) {
                    i += 3U;
                    consumed = true;
                }
                break;
            case 0x35U:
                if (i + 3U <= n && ie[i] == 0x35U && ie[i + 1U] == 1U) {
                    i += 3U;
                    consumed = true;
                }
                break;
            case 0x36U:
                if (i + 3U <= n && ie[i] == 0x36U && ie[i + 1U] == 1U) {
                    i += 3U;
                    consumed = true;
                }
                break;
            case 0x37U:
                if (i + 3U <= n && ie[i] == 0x37U && ie[i + 1U] == 1U) {
                    i += 3U;
                    consumed = true;
                }
                break;
            case 0x38U:
                if (i + 4U <= n && ie[i] == 0x38U && ie[i + 1U] == 2U) {
                    i += 4U;
                    consumed = true;
                }
                break;
            case 0x39U:
                if (i + 3U <= n && ie[i] == 0x39U && ie[i + 1U] == 1U) {
                    i += 3U;
                    consumed = true;
                }
                break;
            case 0x1DU:
            case 0x1EU:
                if (i + 2U <= n && ie[i] == b) {
                    const std::uint8_t len = ie[i + 1];
                    const std::size_t chunk = 2U + static_cast<std::size_t>(len);
                    if (chunk >= 8U && chunk <= 98U && i + chunk <= n) {
                        i += chunk;
                        consumed = true;
                    }
                }
                break;
            case 0x1FU:
                if (i + 2U <= n && ie[i] == 0x1FU) {
                    const std::uint8_t len = ie[i + 1];
                    const std::size_t chunk = 2U + static_cast<std::size_t>(len);
                    if (chunk >= 3U && chunk <= 9U && i + chunk <= n) {
                        i += chunk;
                        consumed = true;
                    }
                }
                break;
            case 0x20U:
                if (i + 2U <= n && ie[i] == 0x20U) {
                    const std::uint8_t len = ie[i + 1];
                    const std::size_t chunk = 2U + static_cast<std::size_t>(len);
                    if (chunk >= 4U && chunk <= 5U && i + chunk <= n) {
                        i += chunk;
                        consumed = true;
                    }
                }
                break;
            case 0x21U:
                if (i + 2U <= n && ie[i] == 0x21U) {
                    const std::uint8_t len = ie[i + 1];
                    const std::size_t chunk = 2U + static_cast<std::size_t>(len);
                    if (chunk >= 3U && chunk <= 257U && i + chunk <= n) {
                        i += chunk;
                        consumed = true;
                    }
                }
                break;
            case 0x66U:
                if (i + 2U <= n && ie[i] == 0x66U) {
                    const std::uint8_t len = ie[i + 1];
                    const std::size_t chunk = 2U + static_cast<std::size_t>(len);
                    if (chunk >= 3U && chunk <= 257U && i + chunk <= n) {
                        i += chunk;
                        consumed = true;
                    }
                }
                break;
            case 0x7AU:
                if (i + 3U <= n && ie[i] == 0x7AU) {
                    const std::uint16_t vlen = static_cast<std::uint16_t>(
                        (static_cast<unsigned>(ie[i + 1]) << 8U) | static_cast<unsigned>(ie[i + 2]));
                    const std::size_t chunk = 3U + static_cast<std::size_t>(vlen);
                    if (chunk >= 7U && chunk <= 65538U && i + chunk <= n && i + chunk >= i) {
                        i += chunk;
                        consumed = true;
                    }
                }
                break;
            case 0x7CU:
                if (i + 3U <= n && ie[i] == 0x7CU) {
                    const std::uint16_t vlen = static_cast<std::uint16_t>(
                        (static_cast<unsigned>(ie[i + 1]) << 8U) | static_cast<unsigned>(ie[i + 2]));
                    const std::size_t chunk = 3U + static_cast<std::size_t>(vlen);
                    if (chunk >= 35U && chunk <= 2291U && i + chunk <= n && i + chunk >= i) {
                        i += chunk;
                        consumed = true;
                    }
                }
                break;
            default:
                break;
        }

        if (consumed) {
            continue;
        }
        if (isAttachAcceptHalfOctetType1TvRewrite(b)) {
            i += 1U;
            continue;
        }
        break;
    }
}

void rewriteAttachAcceptMobileIdentities(std::vector<std::uint8_t>& pdu,
                                         const std::uint8_t* ie,
                                         std::size_t n,
                                         std::uint8_t fill,
                                         std::size_t& totalWritten) {
    NASHelperS1AP::AttachAcceptInformationElementsParse aa{};
    if (!NASHelperS1AP::tryParseAttachAcceptInformationElements(ie, n, aa) || !aa.ok) {
        return;
    }
    rewriteAttachAcceptOptionals(pdu, ie, n, aa.mandatory.mandatory_total_octets, fill, totalWritten);
}

/// TS 24.301 table 8.2.21.1: optional IEI @c 0x23 (mobile equipment identity) carries EPS mobile identity (9.9.3.12)
/// value in a TLV with length @c 9 (11 octets total). Other optional IEs are skipped without rewrite here.
void rewriteEmmSecurityModeCompleteMobileIdentities(std::vector<std::uint8_t>& pdu,
                                                    const std::uint8_t* ie,
                                                    std::size_t n,
                                                    std::uint8_t fill,
                                                    std::size_t& totalWritten) {
    if (ie == nullptr || n == 0U) {
        return;
    }
    std::size_t i = 0U;
    while (i < n) {
        const std::uint8_t b = ie[i];
        if (b == 0x23U) {
            if (i + 11U <= n && ie[i + 1U] == 9U) {
                fillEpsMobileIdentityValue(pdu, ie + i + 2U, 9U, fill, totalWritten);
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

void rewriteIdentityResponseMobileIdentity(std::vector<std::uint8_t>& pdu,
                                           const std::uint8_t* ie,
                                           std::size_t n,
                                           std::uint8_t fill,
                                           std::size_t& totalWritten) {
    if (ie == nullptr || n < 1U) {
        return;
    }
    const std::uint8_t len = ie[0];
    if (len == 0U || 1U + static_cast<std::size_t>(len) > n) {
        return;
    }
    fillEpsMobileIdentityValue(pdu, ie + 1U, static_cast<std::size_t>(len), fill, totalWritten);
}

void rewritePlainEmmFromPrefix(std::vector<std::uint8_t>& pdu,
                               const NASHelperS1AP::PlainNasPrefix& plain,
                               std::uint8_t fill,
                               std::size_t& totalWritten) {
    if (!NASHelperS1AP::isEpsMobilityManagementNas(plain.extended_protocol_discriminator)) {
        return;
    }
    if (NASHelperS1AP::collectMobileIdentifierLabels(plain).empty()) {
        return;
    }
    const std::uint8_t* const ie = plain.information_elements;
    const std::size_t n = plain.information_element_octet_count;
    if (ie == nullptr) {
        return;
    }
    if (plain.message_type == NASHelperS1AP::kEmmMessageTypeAttachRequest) {
        rewriteAttachRequestMobileIdentities(pdu, ie, n, fill, totalWritten);
        return;
    }
    if (plain.message_type == NASHelperS1AP::kEmmMessageTypeDetachRequest) {
        rewriteLeadingOctetThenEpsMobileIdentityLv(pdu, ie, n, fill, totalWritten);
        return;
    }
    if (plain.message_type == NASHelperS1AP::kEmmMessageTypeTrackingAreaUpdateRequest) {
        rewriteTrackingAreaUpdateRequestMobileIdentities(pdu, ie, n, fill, totalWritten);
        return;
    }
    if (plain.message_type == NASHelperS1AP::kEmmMessageTypeAttachAccept) {
        rewriteAttachAcceptMobileIdentities(pdu, ie, n, fill, totalWritten);
        return;
    }
    if (plain.message_type == NASHelperS1AP::kEmmMessageTypeTrackingAreaUpdateAccept) {
        rewriteTrackingAreaUpdateAcceptMobileIdentities(pdu, ie, n, fill, totalWritten);
        return;
    }
    if (plain.message_type == NASHelperS1AP::kEmmMessageTypeIdentityResponse) {
        rewriteIdentityResponseMobileIdentity(pdu, ie, n, fill, totalWritten);
        return;
    }
    if (plain.message_type == NASHelperS1AP::kEmmMessageTypeGutiReallocationCommand) {
        rewriteIdentityResponseMobileIdentity(pdu, ie, n, fill, totalWritten);
        return;
    }
    if (plain.message_type == NASHelperS1AP::kEmmMessageTypeSecurityModeComplete) {
        rewriteEmmSecurityModeCompleteMobileIdentities(pdu, ie, n, fill, totalWritten);
    }
}

void rewriteSlice(std::vector<std::uint8_t>& pdu,
                  std::size_t off,
                  std::size_t len,
                  NASHelperS1AP& secForProtectedPdu,
                  bool innerCipheredPlainLayout,
                  std::uint8_t fill,
                  std::size_t& totalWritten);

void rewriteSlice(std::vector<std::uint8_t>& pdu,
                  std::size_t off,
                  std::size_t len,
                  NASHelperS1AP& secForProtectedPdu,
                  bool innerCipheredPlainLayout,
                  std::uint8_t fill,
                  std::size_t& totalWritten) {
    if (off > pdu.size() || len > pdu.size() - off) {
        return;
    }
    std::uint8_t* const slice = pdu.data() + off;

    NASHelperS1AP::PlainNasPrefix plain{};
    if (NASHelperS1AP::tryParsePlainNasPrefix(slice, len, plain, innerCipheredPlainLayout)) {
        rewritePlainEmmFromPrefix(pdu, plain, fill, totalWritten);
        return;
    }

    NASHelperS1AP::SecurityProtectedNasEnvelope sec{};
    if (secForProtectedPdu.tryParseSecurityProtectedNasEnvelope(slice, len, sec)) {
        const std::size_t innerOff = static_cast<std::size_t>(sec.inner_nas_octets - pdu.data());
        NASHelperS1AP empty{};
        rewriteSlice(pdu, innerOff, sec.inner_nas_octet_count, empty, true, fill, totalWritten);
    }
}

}  // namespace

std::size_t NASHelperS1AP::rewriteKnownMobileIdentifiers(std::vector<std::uint8_t>& pdu,
                                                         NASHelperS1AP& securityContextForOuterProtected,
                                                         const NasIdentifierRewriteOptions& options) {
    if (pdu.empty()) {
        return 0U;
    }

    std::size_t totalWritten = 0U;
    PlainNasPrefix plain{};
    if (tryParsePlainNasPrefix(pdu.data(), pdu.size(), plain, false)) {
        rewritePlainEmmFromPrefix(pdu, plain, options.fill_byte, totalWritten);
        return totalWritten;
    }

    SecurityProtectedNasEnvelope sec{};
    if (securityContextForOuterProtected.tryParseSecurityProtectedNasEnvelope(pdu.data(), pdu.size(), sec)) {
        const std::size_t innerOff = static_cast<std::size_t>(sec.inner_nas_octets - pdu.data());
        NASHelperS1AP empty{};
        rewriteSlice(pdu, innerOff, sec.inner_nas_octet_count, empty, true, options.fill_byte, totalWritten);
        return totalWritten;
    }

    NASHelperS1AP emptyTop{};
    if (emptyTop.tryParseSecurityProtectedNasEnvelope(pdu.data(), pdu.size(), sec)) {
        const std::size_t innerOff = static_cast<std::size_t>(sec.inner_nas_octets - pdu.data());
        rewriteSlice(pdu, innerOff, sec.inner_nas_octet_count, emptyTop, true, options.fill_byte, totalWritten);
        return totalWritten;
    }

    return totalWritten;
}
