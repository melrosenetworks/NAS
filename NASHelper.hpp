#pragma once

#include "NasMobileIdentifier.hpp"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

/// When ciphering is enabled in the NAS security context, distinguishes whether the
/// null cipher (e.g. NEA0) is active versus a non-null algorithm.
enum class NasSecurityContextNullEncryptionIndicator : std::uint8_t {
    /// Ciphering is not enabled; null-cipher semantics do not apply.
    CipheringDisabled,
    /// Ciphering is enabled and the null cipher is in use.
    NullEncryptionActive,
    /// Ciphering is enabled and a non-null cipher is in use.
    Encrypted,
};

/// Base interface for EPS (S1AP) and 5GS (NGAP) NAS helpers.
///
/// **Stateful cipher hints:** @c NASHelperS1AP / @c NASHelperNGAP persist Security mode command ciphering
/// semantics across @c processNasOctetStream calls. @c enumerateMobileIdentifiers applies the same optional
/// per-call hint as @c processNasOctetStream (via @c applyCallerNullEncryptionHint semantics) so enumeration
/// matches subsequent parsing of inner/plain NAS. Callers should use the **same** helper instance and hint
/// sequence they use for stream processing, or seed persistence explicitly.
///
/// **Protected PDUs:** enumeration and replacement target **inner/plain** identity value octets only. Outer MAC
/// and security headers are never modified by @c applyMobileIdentifierReplacements (caller-supplied bytes are
/// copied verbatim; re-MAC is out of scope).
///
/// **Thread-safety:** no synchronization; distinct instances or external locking required for concurrent use.
class NASHelper {
public:
    virtual ~NASHelper() = default;

    /// @param octets Octet stream (e.g. NAS message bytes).
    /// @param octetCount Length of @p octets in octets.
    /// @param nullEncryptionIndicator Hint for this PDU. NASHelperNGAP keeps persistent state between calls;
    ///        passing @c CipheringDisabled does not clear that state; @c NullEncryptionActive / @c Encrypted
    ///        override the persisted value when supplied.
    virtual void processNasOctetStream(const std::uint8_t* octets,
                                       std::size_t octetCount,
                                       NasSecurityContextNullEncryptionIndicator nullEncryptionIndicator) = 0;

    /// Locate replaceable mobile/subscriber identity **value** octets in @p pdu (offsets are relative to @p pdu).
    /// Encrypted or unsupported layouts may yield empty lists, opaque spans, or occurrences with empty
    /// @c decoded_digits — see per-access-stratum implementations.
    virtual std::vector<NasMobileIdentifierOccurrence> enumerateMobileIdentifiers(
        std::vector<std::uint8_t>& pdu,
        std::optional<NasSecurityContextNullEncryptionIndicator> null_cipher_hint) = 0;

    /// Patch @p pdu at offsets recorded in @p occurrences_from_enumerate. Each replacement must match the
    /// original span length. Default implementation validates bounds and copies octets; overridden only if
    /// needed by a subclass.
    virtual bool applyMobileIdentifierReplacements(
        std::vector<std::uint8_t>& pdu,
        const std::vector<NasMobileIdentifierOccurrence>& occurrences_from_enumerate,
        const std::vector<NasMobileIdentifierReplacement>& replacements,
        std::string* error_message = nullptr);

    /// Convenience: enumerate → per-occurrence transform → apply. @p transform must return exactly
    /// @c occurrence.length bytes or the operation fails with @c false (no partial apply).
    template<typename F>
    bool transformMobileIdentifiers(std::vector<std::uint8_t>& pdu,
                                    std::optional<NasSecurityContextNullEncryptionIndicator> null_cipher_hint,
                                    F&& transform) {
        std::vector<NasMobileIdentifierOccurrence> occ = enumerateMobileIdentifiers(pdu, null_cipher_hint);
        std::vector<NasMobileIdentifierReplacement> reps;
        reps.reserve(occ.size());
        for (const auto& o : occ) {
            std::vector<std::uint8_t> next = transform(o);
            if (next.size() != o.length) {
                return false;
            }
            NasMobileIdentifierReplacement r;
            r.occurrence_id = o.occurrence_id;
            r.replacement_octets = std::move(next);
            reps.push_back(std::move(r));
        }
        return applyMobileIdentifierReplacements(pdu, occ, reps, nullptr);
    }

    NASHelper(const NASHelper&) = default;
    NASHelper& operator=(const NASHelper&) = default;
    NASHelper(NASHelper&&) = default;
    NASHelper& operator=(NASHelper&&) = default;

protected:
    NASHelper() = default;
};
