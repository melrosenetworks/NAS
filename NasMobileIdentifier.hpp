#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

/// Wire-oriented description of subscriber/mobile identifiers located inside a NAS PDU buffer.
///
/// Non-goals (by design):
/// - No IMSI→pseudonym policy, no MCC/MNC rewriting rules, no global subscriber maps.
/// - This header only describes **where** identity **value octets** live and **how** a caller may
///   re-encode a pseudonym to the **same length** on the wire.
///
/// Thread-safety: @c NasMobileIdentifierOccurrence stores **offsets** into a caller-owned
/// @c std::vector<std::uint8_t>. The buffer must not be resized/reallocated between
/// @c NASHelper::enumerateMobileIdentifiers and @c NASHelper::applyMobileIdentifierReplacements
/// on the same occurrence list.

enum class NasMobileIdentifierKind : std::uint8_t {
    Unknown = 0,
    Imsi,
    Imei,
    Imeisv,
    Gut,
    TmsiPtmsiMtmsi,
    Tmgi,
    NoIdentity,
    Suci,
    SupiImsi,
    FiveGstmsi,
    FiveGGuti,
    MacAddress,
    Eui64,
    Reserved,
    /// Field is present on the wire but treated as opaque (unsupported scheme, truncated payload, or
    /// encrypted payload where this implementation does not decode digits).
    EncryptedOpaque,
};

/// How to re-encode caller-supplied pseudonym octets for the same @c length as the original span.
enum class NasMobileIdentifierWireFormat : std::uint8_t {
    /// TS 24.301 9.9.3.12 — EPS mobile identity **value** octets only (LV/TLV length and IEI are outside the span).
    EpsMobileIdentityValue = 1,
    /// TS 24.501 9.11.3.4 — 5GS mobile identity **value** octets (LV-E value; length field outside the span).
    FiveGsMobileIdentityValue = 2,
    /// TS 24.501 Service request — 5G-S-TMSI **value** octets (after LV-E length); same first-octet preservation
    /// rules as @c FiveGsMobileIdentityValue in this codebase.
    FiveGsServiceRequestStmsiValue = 3,
    /// Length-preserving opaque blob (no TBCD/SUCI structure assumed for decoding or re-encoding).
    OpaqueFixedLength = 4,
};

struct NasMobileIdentifierEncoding {
    NasMobileIdentifierWireFormat wire_format{NasMobileIdentifierWireFormat::OpaqueFixedLength};
    /// EPS: TS 24.301 type of identity (bits 3–1 of first value octet). 5GS: bits 3–1 of first value octet.
    /// @c 255 when not applicable.
    std::uint8_t type_of_identity{255};
    /// EPS/5GS “odd number of digits” indicator (bit 4 of first value octet) for TBCD-style identities.
    bool odd_number_of_digits{false};
    /// SUCI scheme identifier when @c kind == @c Suci and parsed; otherwise @c 255.
    std::uint8_t suci_scheme_id{255};
};

struct NasMobileIdentifierSemantic {
    /// e.g. @c "plain NAS", @c "inner plain NAS", paths including nested NAS message containers.
    std::string layer;
    /// e.g. @c "EPS_mobile_identity (Attach request mandatory)".
    std::string field;
};

struct NasMobileIdentifierOccurrence {
    /// Unique within the vector returned by a single @c enumerateMobileIdentifiers call (0 … n−1).
    std::uint64_t occurrence_id{};
    /// Byte offset from the start of the **same** @c std::vector<std::uint8_t> passed to enumerate/apply.
    std::size_t offset{};
    /// Number of **value** octets (replaceable range); equals required replacement length.
    std::size_t length{};
    NasMobileIdentifierSemantic semantic{};
    NasMobileIdentifierKind kind{NasMobileIdentifierKind::Unknown};
    NasMobileIdentifierEncoding encoding{};
    /// Decimal digits when decodable (TBCD / null-scheme SUCI IMSI, etc.); empty otherwise.
    std::string decoded_digits;
};

struct NasMobileIdentifierReplacement {
    std::uint64_t occurrence_id{};
    std::vector<std::uint8_t> replacement_octets{};
};

namespace nas_mobile_identifier {

/// EPS mobile identity value (TS 24.301 9.9.3.12): TBCD digits for IMSI/IMEI/IMEISV when decodable.
std::string decodeEpsMobileIdentityDigits(const std::uint8_t* value, std::size_t value_len);

/// 5GS mobile identity value (TS 24.501 9.11.3.4): best-effort digits; SUCI null scheme (0) IMSI payload.
std::string decodeFiveGsMobileIdentityDigits(const std::uint8_t* value, std::size_t value_len);

NasMobileIdentifierKind epsKindFromFirstValueOctet(std::uint8_t first_value_octet);

NasMobileIdentifierKind fiveGsKindFromFirstValueOctet(std::uint8_t first_value_octet);

}  // namespace nas_mobile_identifier
