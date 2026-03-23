#include "NasMobileIdentifier.hpp"

namespace nas_mobile_identifier {
namespace {

void appendEpsStyleBcdDigits(std::string& out,
                             const std::uint8_t* v,
                             std::size_t len,
                             bool odd_number_of_digits) {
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
        if (last && !odd_number_of_digits) {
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

}  // namespace

NasMobileIdentifierKind epsKindFromFirstValueOctet(const std::uint8_t first_value_octet) {
    switch (first_value_octet & 0x07U) {
        case 0:
            return NasMobileIdentifierKind::Reserved;
        case 1:
            return NasMobileIdentifierKind::Imsi;
        case 2:
            return NasMobileIdentifierKind::Imei;
        case 3:
            return NasMobileIdentifierKind::Imeisv;
        case 4:
            return NasMobileIdentifierKind::TmsiPtmsiMtmsi;
        case 5:
            return NasMobileIdentifierKind::Tmgi;
        case 6:
            return NasMobileIdentifierKind::Gut;
        case 7:
            return NasMobileIdentifierKind::NoIdentity;
        default:
            return NasMobileIdentifierKind::Unknown;
    }
}

NasMobileIdentifierKind fiveGsKindFromFirstValueOctet(const std::uint8_t first_value_octet) {
    switch (first_value_octet & 0x07U) {
        case 0:
            return NasMobileIdentifierKind::NoIdentity;
        case 1:
            return NasMobileIdentifierKind::Suci;
        case 2:
            return NasMobileIdentifierKind::FiveGGuti;
        case 3:
            return NasMobileIdentifierKind::Imei;
        case 4:
            return NasMobileIdentifierKind::FiveGstmsi;
        case 5:
            return NasMobileIdentifierKind::Imeisv;
        case 6:
            return NasMobileIdentifierKind::MacAddress;
        case 7:
            return NasMobileIdentifierKind::Eui64;
        default:
            return NasMobileIdentifierKind::Unknown;
    }
}

std::string decodeEpsMobileIdentityDigits(const std::uint8_t* value, const std::size_t value_len) {
    if (value == nullptr || value_len < 1U) {
        return {};
    }
    const std::uint8_t t = static_cast<std::uint8_t>(value[0] & 0x07U);
    const bool odd = (value[0] & 0x08U) != 0U;
    if (t == 1U || t == 2U || t == 3U) {
        std::string digits;
        appendEpsStyleBcdDigits(digits, value, value_len, odd);
        return digits;
    }
    return {};
}

std::string decodeFiveGsMobileIdentityDigits(const std::uint8_t* value, const std::size_t value_len) {
    if (value == nullptr || value_len < 1U) {
        return {};
    }
    const std::uint8_t t = static_cast<std::uint8_t>(value[0] & 0x07U);
    const bool odd = (value[0] & 0x08U) != 0U;
    if (t == 3U || t == 5U) {
        std::string digits;
        appendEpsStyleBcdDigits(digits, value, value_len, odd);
        return digits;
    }
    // SUCI: after first octet, routing indicator (2 octets), protection scheme Id (1 octet), then scheme output.
    if (t == 1U && value_len >= 4U) {
        const std::uint8_t scheme = value[3];
        if (scheme == 0U && value_len > 4U) {
            std::string digits;
            appendEpsStyleBcdDigits(digits, value + 4U, value_len - 4U, odd);
            return digits;
        }
    }
    return {};
}

}  // namespace nas_mobile_identifier
