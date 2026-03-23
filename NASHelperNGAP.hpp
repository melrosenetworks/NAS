#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

#include "NASHelper.hpp"

/// 5GS NAS PDU layout helpers for NGAP-carrying NAS (see 3GPP TS 24.501).
///
/// Extended protocol discriminator (octet 0) values used here:
///   - 126 (0x7E) decimal: 5GS mobility management messages (5GMM)
///   - 46 (0x2E) decimal: 5GS session management messages (5GSM)
///
/// Security header type (bits 0–3) is in **octet 1** (immediately after the EPD). Plain NAS uses 0000 in that
/// nibble; non-zero values indicate a security-protected NAS PDU.
///
/// PDU session identity and procedure transaction identity apply only to 5GSM (EPD 46).
///
/// Plain NAS message (security header type bits 0–3 of octet 1 equal to 0000):
///   octet 0: extended protocol discriminator
///   octet 1: security header type (bits 0–3); bits 4–7 spare or per TS 24.501
///   octet 2: for 5GMM — message type; for 5GSM — PDU session identity (bits 0–7)
///   octet 3: for 5GSM — procedure transaction identity
///   octet 4: for 5GSM — message type
///   octet 3+ (5GMM): remaining information elements
///   octet 5+ (5GSM): remaining information elements
///
/// 5GMM Security mode command (message type 0x5D): the first octet after the message type (first IE octet) encodes
/// the selected NAS security algorithms — bits 7–4 ciphering algorithm, bits 3–0 integrity protection algorithm
/// (per TS 24.501). Ciphering algorithm value 0 is NEA0 (null encryption); any other value implies non-null
/// encryption is selected.
///
/// Security-protected NAS message (lower nibble of octet 1 not equal to 0000):
///   octet 0: extended protocol discriminator
///   octet 1: security header type (bits 0–3); inner NAS security algorithms (SMC) are read only when this value
///            is 3 decimal (integrity protected with new 5G NAS security context, TS 24.501).
///   octets 2–5: message authentication code (four octets)
///   octet 6: sequence number
///   octet 7+: inner NAS octets using the same plain layout rules (EPD at inner offset 0, …)
class NASHelperNGAP : public NASHelper {
public:
    /// 5GS mobility management (5GMM) NAS messages.
    static constexpr std::uint8_t kExtendedProtocolDiscriminator5gsMobilityManagement = 126;
    /// 5GS session management (5GSM) NAS messages (PDU session identity and PTI apply only here).
    static constexpr std::uint8_t kExtendedProtocolDiscriminator5gsSessionManagement = 46;

    static constexpr bool is5gsMobilityManagementNas(std::uint8_t extendedProtocolDiscriminator) {
        return extendedProtocolDiscriminator == kExtendedProtocolDiscriminator5gsMobilityManagement;
    }

    static constexpr bool is5gsSessionManagementNas(std::uint8_t extendedProtocolDiscriminator) {
        return extendedProtocolDiscriminator == kExtendedProtocolDiscriminator5gsSessionManagement;
    }

    /// Lower nibble of octet 1 — security header type (first octet after the EPD).
    static constexpr std::uint8_t securityHeaderTypeFromOctet1(std::uint8_t octet1) {
        return static_cast<std::uint8_t>(octet1 & 0x0FU);
    }

    /// TS 24.501: integrity protected and ciphered (0b0010) or with new security context (0b0100).
    static constexpr bool securityHeaderTypeIndicatesCipheredNasPayload(std::uint8_t octet1) {
        const std::uint8_t t = securityHeaderTypeFromOctet1(octet1);
        return t == 2U || t == 4U;
    }

    /// 5GMM message type for Security mode command (TS 24.501).
    static constexpr std::uint8_t k5gmmMessageTypeSecurityModeCommand = 0x5D;
    /// 5GMM message type for Security mode complete (TS 24.501).
    static constexpr std::uint8_t k5gmmMessageTypeSecurityModeComplete = 0x5E;
    /// 5GMM message type for Registration request (TS 24.501).
    static constexpr std::uint8_t k5gmmMessageTypeRegistrationRequest = 0x41;
    /// 5GMM message type for Registration accept (TS 24.501).
    static constexpr std::uint8_t k5gmmMessageTypeRegistrationAccept = 0x42;
    /// 5GMM message type for UL NAS transport (TS 24.501).
    static constexpr std::uint8_t k5gmmMessageTypeUlNasTransport = 0x67;
    /// 5GMM message type for DL NAS transport (TS 24.501).
    static constexpr std::uint8_t k5gmmMessageTypeDlNasTransport = 0x68;
    /// 5GMM message type for Deregistration request (UE originating) (TS 24.501).
    static constexpr std::uint8_t k5gmmMessageTypeDeregistrationRequestUeOriginating = 0x45;
    /// 5GMM message type for Service request (TS 24.501).
    static constexpr std::uint8_t k5gmmMessageTypeServiceRequest = 0x4C;
    /// 5GMM message type for Service accept (TS 24.501).
    static constexpr std::uint8_t k5gmmMessageTypeServiceAccept = 0x4E;
    /// 5GMM message type for Identity request (TS 24.501).
    static constexpr std::uint8_t k5gmmMessageTypeIdentityRequest = 0x5B;
    /// 5GMM message type for Identity response (TS 24.501).
    static constexpr std::uint8_t k5gmmMessageTypeIdentityResponse = 0x5C;
    /// 5GMM message type for Authentication request (TS 24.501).
    static constexpr std::uint8_t k5gmmMessageTypeAuthenticationRequest = 0x56;
    /// 5GMM message type for Authentication response (TS 24.501).
    static constexpr std::uint8_t k5gmmMessageTypeAuthenticationResponse = 0x57;

    /// Octet after Registration request message identity: bits 1–3 = 5GS registration type, bits 5–7 = ngKSI (TS 24.501).
    static constexpr std::uint8_t fiveGsRegistrationTypeFromRegistrationRequestOctet(std::uint8_t octet) {
        return static_cast<std::uint8_t>(octet & 0x07U);
    }

    /// ngKSI in bits 5–7 of the same octet as @ref fiveGsRegistrationTypeFromRegistrationRequestOctet.
    static constexpr std::uint8_t ngKsiFromRegistrationRequestOctet(std::uint8_t octet) {
        return static_cast<std::uint8_t>((octet >> 4) & 0x07U);
    }

    /// Mandatory fields immediately following the Registration request message type octet (TS 24.501 §8.2.6).
    struct RegistrationRequestMandatoryFields {
        std::uint8_t registration_type_and_ngksi_octet{};
        const std::uint8_t* five_gs_mobile_identity_value{};
        std::size_t five_gs_mobile_identity_value_octet_count{};
        /// Total octets consumed from the start of @p information_elements (mandatory part only).
        std::size_t mandatory_total_octets{};
    };

    /// One optional IE after the mandatory part.
    struct RegistrationRequestOptionalInformationElement {
        enum class Encoding { Tv1, Tlv, TlvE };

        std::uint8_t iei{};
        Encoding encoding{Encoding::Tlv};
        /// For @c Tv1: full single octet (IEI in bits 5–8, value in bits 1–4 per Type 1 format).
        std::uint8_t tv1_octet{};
        /// Value bytes only (for @c Tlv / @c TlvE).
        std::vector<std::uint8_t> value{};
    };

    struct RegistrationRequestInformationElementsParse {
        bool ok{false};
        RegistrationRequestMandatoryFields mandatory{};
        std::vector<RegistrationRequestOptionalInformationElement> optionals{};
        const std::uint8_t* unparsed_begin{};
        std::size_t unparsed_octet_count{};
    };

    /// Parses Registration request body starting at the first octet after the message type (same as
    /// PlainNasPrefix::information_elements when message type is @ref k5gmmMessageTypeRegistrationRequest).
    static bool tryParseRegistrationRequestInformationElements(const std::uint8_t* informationElements,
                                                             std::size_t informationElementOctetCount,
                                                             RegistrationRequestInformationElementsParse& out);

    /// Mandatory field immediately following the Registration accept message type octet: 5GS registration result (LV) (TS 24.501).
    struct RegistrationAcceptMandatoryFields {
        /// First octet of the LV: length of the registration result value.
        std::uint8_t five_gs_registration_result_length_octet{};
        const std::uint8_t* five_gs_registration_result_value{};
        std::size_t five_gs_registration_result_value_octet_count{};
        std::size_t mandatory_total_octets{};
    };

    struct RegistrationAcceptOptionalInformationElement {
        enum class Encoding { Tv1, Tlv, TlvE };

        std::uint8_t iei{};
        Encoding encoding{Encoding::Tlv};
        std::uint8_t tv1_octet{};
        std::vector<std::uint8_t> value{};
    };

    struct RegistrationAcceptInformationElementsParse {
        bool ok{false};
        RegistrationAcceptMandatoryFields mandatory{};
        std::vector<RegistrationAcceptOptionalInformationElement> optionals{};
        const std::uint8_t* unparsed_begin{};
        std::size_t unparsed_octet_count{};
    };

    /// Parses Registration accept body starting at the first octet after the message type (same as
    /// PlainNasPrefix::information_elements when message type is @ref k5gmmMessageTypeRegistrationAccept).
    static bool tryParseRegistrationAcceptInformationElements(const std::uint8_t* informationElements,
                                                              std::size_t informationElementOctetCount,
                                                              RegistrationAcceptInformationElementsParse& out);

    /// First octet after UL NAS TRANSPORT message type: low half (bits 1–4) = payload container type, high half
    /// (bits 5–8) = spare, per TS 24.501 ordering of the two V 1/2 fields (same convention as other combined half-octet IEs).
    static constexpr std::uint8_t ulNasTransportPayloadContainerTypeHalfOctet(std::uint8_t octet) {
        return static_cast<std::uint8_t>(octet & 0x0FU);
    }

    static constexpr std::uint8_t ulNasTransportSpareHalfOctetHighNibble(std::uint8_t octet) {
        return static_cast<std::uint8_t>((octet >> 4) & 0x0FU);
    }

    struct UlNasTransportMandatoryFields {
        std::uint8_t payload_container_type_and_spare_octet{};
        const std::uint8_t* payload_container_value{};
        std::size_t payload_container_value_octet_count{};
        std::size_t mandatory_total_octets{};
    };

    struct UlNasTransportOptionalInformationElement {
        enum class Encoding { Tv1, Tv2, Tlv };

        std::uint8_t iei{};
        Encoding encoding{Encoding::Tlv};
        /// For @c Tv1: single octet (IEI high nibble, value low nibble).
        std::uint8_t tv1_octet{};
        /// For @c Tv2: PDU session ID / old PDU session ID value (one octet after the IEI).
        std::uint8_t tv2_value_octet{};
        std::vector<std::uint8_t> value{};
    };

    struct UlNasTransportInformationElementsParse {
        bool ok{false};
        UlNasTransportMandatoryFields mandatory{};
        std::vector<UlNasTransportOptionalInformationElement> optionals{};
        const std::uint8_t* unparsed_begin{};
        std::size_t unparsed_octet_count{};
    };

    /// Parses UL NAS TRANSPORT body from the first octet after the message type (TS 24.501).
    static bool tryParseUlNasTransportInformationElements(const std::uint8_t* informationElements,
                                                          std::size_t informationElementOctetCount,
                                                          UlNasTransportInformationElementsParse& out);

    /// DL NAS TRANSPORT uses the same payload-container-type + spare octet layout as UL (TS 24.501).
    static constexpr std::uint8_t dlNasTransportPayloadContainerTypeHalfOctet(std::uint8_t octet) {
        return ulNasTransportPayloadContainerTypeHalfOctet(octet);
    }

    static constexpr std::uint8_t dlNasTransportSpareHalfOctetHighNibble(std::uint8_t octet) {
        return ulNasTransportSpareHalfOctetHighNibble(octet);
    }

    struct DlNasTransportMandatoryFields {
        std::uint8_t payload_container_type_and_spare_octet{};
        const std::uint8_t* payload_container_value{};
        std::size_t payload_container_value_octet_count{};
        std::size_t mandatory_total_octets{};
    };

    struct DlNasTransportOptionalInformationElement {
        enum class Encoding { Tv2, Tlv };

        std::uint8_t iei{};
        Encoding encoding{Encoding::Tlv};
        std::uint8_t tv2_value_octet{};
        std::vector<std::uint8_t> value{};
    };

    struct DlNasTransportInformationElementsParse {
        bool ok{false};
        DlNasTransportMandatoryFields mandatory{};
        std::vector<DlNasTransportOptionalInformationElement> optionals{};
        const std::uint8_t* unparsed_begin{};
        std::size_t unparsed_octet_count{};
    };

    static bool tryParseDlNasTransportInformationElements(const std::uint8_t* informationElements,
                                                          std::size_t informationElementOctetCount,
                                                          DlNasTransportInformationElementsParse& out);

    /// Combined octet after Deregistration request (UE originating) message type: bits 1–3 = de-registration type,
    /// bits 5–7 = ngKSI (same packing as registration request; TS 24.501).
    static constexpr std::uint8_t deregistrationTypeFromDeregistrationRequestOctet(std::uint8_t octet) {
        return static_cast<std::uint8_t>(octet & 0x07U);
    }

    static constexpr std::uint8_t ngKsiFromDeregistrationRequestOctet(std::uint8_t octet) {
        return static_cast<std::uint8_t>((octet >> 4) & 0x07U);
    }

    struct DeregistrationRequestUeOriginatingMandatoryFields {
        std::uint8_t deregistration_type_and_ngksi_octet{};
        const std::uint8_t* five_gs_mobile_identity_value{};
        std::size_t five_gs_mobile_identity_value_octet_count{};
        std::size_t mandatory_total_octets{};
    };

    struct DeregistrationRequestUeOriginatingOptionalInformationElement {
        enum class Encoding { Tlv, TlvE };

        std::uint8_t iei{};
        Encoding encoding{Encoding::Tlv};
        std::vector<std::uint8_t> value{};
    };

    struct DeregistrationRequestUeOriginatingInformationElementsParse {
        bool ok{false};
        DeregistrationRequestUeOriginatingMandatoryFields mandatory{};
        std::vector<DeregistrationRequestUeOriginatingOptionalInformationElement> optionals{};
        const std::uint8_t* unparsed_begin{};
        std::size_t unparsed_octet_count{};
    };

    /// Deregistration request (UE originating) body from the first octet after the message type (TS 24.501).
    static bool tryParseDeregistrationRequestUeOriginatingInformationElements(
        const std::uint8_t* informationElements,
        std::size_t informationElementOctetCount,
        DeregistrationRequestUeOriginatingInformationElementsParse& out);

    /// Octet after Service request message type: bits 1–4 = service type, bits 5–7 = ngKSI (TS 24.501).
    static constexpr std::uint8_t serviceTypeFromServiceRequestOctet(std::uint8_t octet) {
        return static_cast<std::uint8_t>(octet & 0x0FU);
    }

    static constexpr std::uint8_t ngKsiFromServiceRequestOctet(std::uint8_t octet) {
        return static_cast<std::uint8_t>((octet >> 4) & 0x07U);
    }

    struct ServiceRequestMandatoryFields {
        std::uint8_t ngksi_and_service_type_octet{};
        const std::uint8_t* five_g_s_tmsi_value{};
        std::size_t five_g_s_tmsi_value_octet_count{};
        std::size_t mandatory_total_octets{};
    };

    struct ServiceRequestOptionalInformationElement {
        enum class Encoding { Tlv, TlvE };

        std::uint8_t iei{};
        Encoding encoding{Encoding::Tlv};
        std::vector<std::uint8_t> value{};
    };

    struct ServiceRequestInformationElementsParse {
        bool ok{false};
        ServiceRequestMandatoryFields mandatory{};
        std::vector<ServiceRequestOptionalInformationElement> optionals{};
        const std::uint8_t* unparsed_begin{};
        std::size_t unparsed_octet_count{};
    };

    static bool tryParseServiceRequestInformationElements(const std::uint8_t* informationElements,
                                                          std::size_t informationElementOctetCount,
                                                          ServiceRequestInformationElementsParse& out);

    /// Service accept has no mandatory IEs after the message type; only optional TLV / TLV-E (TS 24.501).
    struct ServiceAcceptOptionalInformationElement {
        enum class Encoding { Tlv, TlvE };

        std::uint8_t iei{};
        Encoding encoding{Encoding::Tlv};
        std::vector<std::uint8_t> value{};
    };

    struct ServiceAcceptInformationElementsParse {
        bool ok{false};
        std::vector<ServiceAcceptOptionalInformationElement> optionals{};
        const std::uint8_t* unparsed_begin{};
        std::size_t unparsed_octet_count{};
    };

    static bool tryParseServiceAcceptInformationElements(const std::uint8_t* informationElements,
                                                         std::size_t informationElementOctetCount,
                                                         ServiceAcceptInformationElementsParse& out);

    /// Octet after Identity request message type: bits 1–4 = 5GS identity type, bits 5–8 = spare (same low-nibble-first
    /// convention as @ref securityHeaderTypeFromOctet1 for the security header octet).
    static constexpr std::uint8_t identityTypeFromIdentityRequestOctet(std::uint8_t octet) {
        return static_cast<std::uint8_t>(octet & 0x0FU);
    }

    static constexpr std::uint8_t identityRequestSpareHalfOctetHighNibble(std::uint8_t octet) {
        return static_cast<std::uint8_t>((octet >> 4) & 0x0FU);
    }

    struct IdentityRequestInformationElementsParse {
        bool ok{false};
        std::uint8_t identity_type_and_spare_octet{};
        const std::uint8_t* unparsed_begin{};
        std::size_t unparsed_octet_count{};
    };

    static bool tryParseIdentityRequestInformationElements(const std::uint8_t* informationElements,
                                                           std::size_t informationElementOctetCount,
                                                           IdentityRequestInformationElementsParse& out);

    /// Mandatory LV-E 5GS mobile identity after Identity response message type (TS 24.501).
    struct IdentityResponseInformationElementsParse {
        bool ok{false};
        const std::uint8_t* mobile_identity_value{};
        std::size_t mobile_identity_value_octet_count{};
        std::size_t mandatory_total_octets{};
        const std::uint8_t* unparsed_begin{};
        std::size_t unparsed_octet_count{};
    };

    static bool tryParseIdentityResponseInformationElements(const std::uint8_t* informationElements,
                                                            std::size_t informationElementOctetCount,
                                                            IdentityResponseInformationElementsParse& out);

    /// Octet after Authentication request message type: ngKSI + spare half octet (same 3+4 bit layout as
    /// @ref ngKsiFromSecurityModeCommandOctet / @ref securityModeCommandSpareHalfOctetLowNibble).
    static constexpr std::uint8_t ngKsiFromAuthenticationRequestOctet(std::uint8_t octet) {
        return ngKsiFromSecurityModeCommandOctet(octet);
    }

    static constexpr std::uint8_t authenticationRequestSpareHalfOctetLowNibble(std::uint8_t octet) {
        return securityModeCommandSpareHalfOctetLowNibble(octet);
    }

    struct AuthenticationRequestMandatoryFields {
        std::uint8_t ngksi_and_spare_octet{};
        const std::uint8_t* abba_value{};
        std::size_t abba_value_octet_count{};
        std::size_t mandatory_total_octets{};
    };

    struct AuthenticationRequestOptionalInformationElement {
        enum class Encoding { TvRand, Tlv, TlvE };

        std::uint8_t iei{};
        Encoding encoding{Encoding::Tlv};
        std::vector<std::uint8_t> value{};
    };

    struct AuthenticationRequestInformationElementsParse {
        bool ok{false};
        AuthenticationRequestMandatoryFields mandatory{};
        std::vector<AuthenticationRequestOptionalInformationElement> optionals{};
        const std::uint8_t* unparsed_begin{};
        std::size_t unparsed_octet_count{};
    };

    static bool tryParseAuthenticationRequestInformationElements(const std::uint8_t* informationElements,
                                                                 std::size_t informationElementOctetCount,
                                                                 AuthenticationRequestInformationElementsParse& out);

    /// Authentication response: no mandatory IEs after message type; optional TLV 0x2D and TLV-E 0x78 (TS 24.501).
    struct AuthenticationResponseOptionalInformationElement {
        enum class Encoding { Tlv, TlvE };

        std::uint8_t iei{};
        Encoding encoding{Encoding::Tlv};
        std::vector<std::uint8_t> value{};
    };

    struct AuthenticationResponseInformationElementsParse {
        bool ok{false};
        std::vector<AuthenticationResponseOptionalInformationElement> optionals{};
        const std::uint8_t* unparsed_begin{};
        std::size_t unparsed_octet_count{};
    };

    static bool tryParseAuthenticationResponseInformationElements(const std::uint8_t* informationElements,
                                                                  std::size_t informationElementOctetCount,
                                                                  AuthenticationResponseInformationElementsParse& out);

    /// Octet after selected NAS security algorithms in Security mode command: bits 5–7 = ngKSI, bits 1–4 = spare (TS 24.501).
    static constexpr std::uint8_t ngKsiFromSecurityModeCommandOctet(std::uint8_t octet) {
        return static_cast<std::uint8_t>((octet >> 4) & 0x07U);
    }

    static constexpr std::uint8_t securityModeCommandSpareHalfOctetLowNibble(std::uint8_t octet) {
        return static_cast<std::uint8_t>(octet & 0x0FU);
    }

    struct SecurityModeCommandMandatoryFields {
        std::uint8_t selected_nas_security_algorithms_octet{};
        std::uint8_t ngksi_and_spare_octet{};
        const std::uint8_t* replayed_ue_security_capabilities_value{};
        std::size_t replayed_ue_security_capabilities_value_octet_count{};
        std::size_t mandatory_total_octets{};
    };

    struct SecurityModeCommandOptionalInformationElement {
        enum class Encoding { Tv1, Tv2, Tlv, TlvE };

        std::uint8_t iei{};
        Encoding encoding{Encoding::Tlv};
        std::uint8_t tv1_octet{};
        std::uint8_t tv2_value_octet{};
        std::vector<std::uint8_t> value{};
    };

    struct SecurityModeCommandInformationElementsParse {
        bool ok{false};
        SecurityModeCommandMandatoryFields mandatory{};
        std::vector<SecurityModeCommandOptionalInformationElement> optionals{};
        const std::uint8_t* unparsed_begin{};
        std::size_t unparsed_octet_count{};
    };

    static bool tryParseSecurityModeCommandInformationElements(const std::uint8_t* informationElements,
                                                               std::size_t informationElementOctetCount,
                                                               SecurityModeCommandInformationElementsParse& out);

    /// Security mode complete: no mandatory IEs after message type; optional TLV-E only (TS 24.501).
    struct SecurityModeCompleteOptionalInformationElement {
        std::uint8_t iei{};
        std::vector<std::uint8_t> value{};
    };

    struct SecurityModeCompleteInformationElementsParse {
        bool ok{false};
        std::vector<SecurityModeCompleteOptionalInformationElement> optionals{};
        const std::uint8_t* unparsed_begin{};
        std::size_t unparsed_octet_count{};
    };

    static bool tryParseSecurityModeCompleteInformationElements(const std::uint8_t* informationElements,
                                                                std::size_t informationElementOctetCount,
                                                                SecurityModeCompleteInformationElementsParse& out);

    /// Short name for the 5GS NAS message type value (message type IE) per TS 24.501. @c nullptr if unknown for @p epd.
    static const char* describe5gsNasMessageType(std::uint8_t extendedProtocolDiscriminator,
                                                 std::uint8_t messageType);

    /// NAS security algorithms octet: ciphering algorithm (bits 7–4 / upper nibble). Value 0 is null encryption (NEA0).
    static constexpr std::uint8_t nasSecurityAlgorithmsCipheringNibble(std::uint8_t nasSecurityAlgorithmsOctet) {
        return static_cast<std::uint8_t>((nasSecurityAlgorithmsOctet >> 4) & 0x0FU);
    }

    /// Ciphering algorithm nibble 0 — NEA0 (null encryption).
    static constexpr std::uint8_t kNasCipheringAlgorithmNullEncryptionNibble = 0;

    /// Security header type (decimal) at which a security-protected NAS PDU may carry inner SMC NAS security
    /// algorithms in this implementation.
    static constexpr std::uint8_t kSecurityHeaderTypeInnerNasSecurityAlgorithms = 3;

    /// NAS security algorithms octet: integrity protection algorithm (bits 3–0 / lower nibble).
    static constexpr std::uint8_t nasSecurityAlgorithmsIntegrityNibble(std::uint8_t nasSecurityAlgorithmsOctet) {
        return static_cast<std::uint8_t>(nasSecurityAlgorithmsOctet & 0x0FU);
    }

    NASHelperNGAP() = default;
    ~NASHelperNGAP() override = default;

    void processNasOctetStream(const std::uint8_t* octets,
                               std::size_t octetCount,
                               NasSecurityContextNullEncryptionIndicator nullEncryptionIndicator) override;

    std::vector<NasMobileIdentifierOccurrence> enumerateMobileIdentifiers(
        std::vector<std::uint8_t>& pdu,
        std::optional<NasSecurityContextNullEncryptionIndicator> null_cipher_hint) override;

    /// Last NAS ciphering semantics learned from a 5GMM Security mode command (inner or plain). Updated on each
    /// successful @ref processNasOctetStream when SMC algorithms are present; used for subsequent calls (e.g.
    /// whether to treat inner NAS as plaintext). Caller may seed with @ref setPersistedNullEncryptionIndicator.
    NasSecurityContextNullEncryptionIndicator persistedNullEncryptionIndicator() const {
        return persisted_null_encryption_indicator_;
    }

    void setPersistedNullEncryptionIndicator(NasSecurityContextNullEncryptionIndicator indicator) {
        persisted_null_encryption_indicator_ = indicator;
    }

    /// Last NAS security algorithms octet from a 5GMM Security mode command (plain or inner), if any.
    std::optional<std::uint8_t> persistedNasSecurityAlgorithmsOctet() const {
        return persisted_nas_security_algorithms_octet_;
    }

    /// Plain NAS prefix (security header type bits 0–3 of octet 1 are 0000).
    struct PlainNasPrefix {
        std::uint8_t extended_protocol_discriminator{};
        /// Octet 1: security header type in bits 0–3 (zero here); bits 4–7 spare or per message.
        std::uint8_t octet1{};
        /// Octet 2: 5GMM — message type; 5GSM — PDU session identity.
        std::uint8_t octet2{};
        /// 5GSM only: procedure transaction identity (octet 3). Zero when EPD is not 5GSM.
        std::uint8_t procedure_transaction_identity{};
        /// 5GMM: same as octet 2 (message type). 5GSM: message type from octet 4.
        std::uint8_t message_type{};
        const std::uint8_t* information_elements{};
        std::size_t information_element_octet_count{};
    };

    /// When @p plain is 5GMM with message type Security mode command and IEs include at least one octet, sets
    /// @p nasSecurityAlgorithmsOctetOut to that first IE octet.
    static bool tryGetSecurityModeCommandNasSecurityAlgorithmsOctet(const PlainNasPrefix& plain,
                                                                    std::uint8_t& nasSecurityAlgorithmsOctetOut);

    /// Outermost octets of a security-protected NAS PDU before the inner plain NAS message.
    struct SecurityProtectedNasEnvelope {
        std::uint8_t extended_protocol_discriminator{};
        /// Octet 1: security header type in bits 0–3 (non-zero here).
        std::uint8_t octet1_security_header{};
        std::uint8_t security_header_type{};
        /// Message authentication code, octets 2–5 of the security-protected NAS PDU.
        std::array<std::uint8_t, 4> message_authentication_code{};
        std::uint8_t sequence_number{};
        /// Inner NAS begins with extended protocol discriminator; same plain rules by inner EPD.
        const std::uint8_t* inner_nas_octets{};
        std::size_t inner_nas_octet_count{};
        /// From the prior processed Security mode command (persisted on @ref NASHelperNGAP). Each secured PDU
        /// presents this so handlers see which NAS security algorithms apply before interpreting this message.
        std::optional<std::uint8_t> preceding_message_nas_security_algorithms_octet{};
        /// Ciphering semantics matching @ref preceding_message_nas_security_algorithms_octet when known.
        std::optional<NasSecurityContextNullEncryptionIndicator> preceding_message_ciphering_indicator{};
        /// When outer @ref security_header_type is @ref kSecurityHeaderTypeInnerNasSecurityAlgorithms and the inner
        /// NAS is plain 5GMM Security mode command: first IE octet (NAS security algorithms).
        std::optional<std::uint8_t> inner_nas_security_algorithms_octet{};
        /// Set with @ref inner_nas_security_algorithms_octet from the ciphering nibble. Empty if outer security
        /// header type is not @ref kSecurityHeaderTypeInnerNasSecurityAlgorithms, or inner is not plain SMC, etc.
        std::optional<NasSecurityContextNullEncryptionIndicator> inner_ciphering_indicator{};
    };

    /// IEI for NAS message container (TLV-E), TS 24.501.
    static constexpr std::uint8_t kIeiNasMessageContainer = 0x71;

    /// Result of interpreting a NAS message container value as an inner NAS PDU.
    enum class ContainedNasPduKind { Plain, SecurityProtected };

    struct ContainedNasPduParse {
        ContainedNasPduKind kind{};
        PlainNasPrefix plain{};
        SecurityProtectedNasEnvelope secured{};
    };

    /// Parses @p valueOctets as plain NAS or security-protected NAS using **empty** SMC persistence (default
    /// @c NASHelperNGAP instance for the protected path). @return false if neither layout matches.
    static bool tryParseNasMessageContainerValueWithEmptyContext(const std::uint8_t* valueOctets,
                                                                 std::size_t valueOctetCount,
                                                                 ContainedNasPduParse& out);

    /// @param innerTreatCipheredSecurityAsPlainLayout If true (inner NAS only): when security header type
    ///        indicates a ciphered payload (see @ref securityHeaderTypeIndicatesCipheredNasPayload), still apply
    ///        the plain NAS octet layout (EPD, message type offsets). If false, only security nibble 0000 is plain.
    /// @return false if @p octetCount is too short or the security header is not accepted as plain for this mode.
    static bool tryParsePlainNasPrefix(const std::uint8_t* octets,
                                     std::size_t octetCount,
                                     PlainNasPrefix& out,
                                     bool innerTreatCipheredSecurityAsPlainLayout = false);

    /// Human-readable names of mobile / subscriber identifiers in this plain 5GMM NAS (TS 24.501). Empty when none
    /// (e.g. 5GSM, unknown EPD, or message types without parsed identity fields).
    static std::vector<std::string> collectMobileIdentifierLabels(const PlainNasPrefix& plain);

    /// Table 9.11.3.4.1 @c type_of_identity from bits 3–1 of the first 5GS mobile identity value octet.
    static const char* describeFiveGsMobileIdentityTypeBits123(std::uint8_t firstValueOctet);

    struct MobileIdentitySummaryEntry {
        std::string layer;
        std::string field;
        std::string kind;
        std::vector<std::uint8_t> value;
    };

    /// @param layer e.g. @c "plain NAS" or @c "inner plain NAS". Recurses into Security mode complete NAS message
    /// container (IEI 0x71) with an extended layer string.
    static void appendMobileIdentitySummaries(const PlainNasPrefix& plain,
                                              const std::string& layer,
                                              std::vector<MobileIdentitySummaryEntry>& out);

    static std::vector<MobileIdentitySummaryEntry> collectMobileIdentitySummaries(const PlainNasPrefix& plain,
                                                                                    const std::string& layer);

    /// Fill byte for @ref rewriteKnownMobileIdentifiers (default @c 0).
    struct NasIdentifierRewriteOptions {
        std::uint8_t fill_byte{0};
    };

    /// Overwrites octets in known mobile-identity fields (mandatory/optional 5GS mobile identities, Security mode
    /// complete TLV-E 0x77/0x78, nested NAS message container payloads) with @p options.fill_byte. For each 5GS
    /// mobile identity value (TS 24.501 §9.11.3.4), the **lower** nibble of the first value octet (type of identity
    /// and odd/even) is left unchanged; the **upper** nibble (first identity digit) and all further value octets
    /// are filled. For a security-protected outer PDU, only the **inner** NAS octets are modified; MAC and outer
    /// header are unchanged.
    /// @return Number of octets overwritten.
    static std::size_t rewriteKnownMobileIdentifiers(std::vector<std::uint8_t>& pdu,
                                                     NASHelperNGAP& securityContextForOuterProtected,
                                                     const NasIdentifierRewriteOptions& options);

    /// @return false if @p octetCount is shorter than the seven-octet outer header, or octet 1 low nibble is 0000
    ///         (plain NAS). Any octets after the outer header are exposed as inner NAS without requiring them to
    ///         parse as plain (e.g. ciphered payload). Fills preceding-message algorithm fields from persisted SMC
    ///         state so each secured PDU presents context established for the next message in the stream.
    bool tryParseSecurityProtectedNasEnvelope(const std::uint8_t* octets,
                                              std::size_t octetCount,
                                              SecurityProtectedNasEnvelope& out);

    NASHelperNGAP(const NASHelperNGAP&) = default;
    NASHelperNGAP& operator=(const NASHelperNGAP&) = default;
    NASHelperNGAP(NASHelperNGAP&&) = default;
    NASHelperNGAP& operator=(NASHelperNGAP&&) = default;

private:
    void applyCallerNullEncryptionHint(NasSecurityContextNullEncryptionIndicator hint);
    void updatePersistedFromNasSecurityAlgorithmsOctet(std::uint8_t nasSecurityAlgorithmsOctet);

    NasSecurityContextNullEncryptionIndicator persisted_null_encryption_indicator_ =
        NasSecurityContextNullEncryptionIndicator::CipheringDisabled;
    std::optional<std::uint8_t> persisted_nas_security_algorithms_octet_{};

    static constexpr std::size_t kPlain5gmmHeaderOctets = 3;
    static constexpr std::size_t kPlain5gsmHeaderOctets = 5;
    static constexpr std::size_t kMacOctets = 4;
    static constexpr std::size_t kSecurityProtectedOuterOctets =
        1 + 1 + kMacOctets + 1;  // EPD + security header + MAC + sequence number
};
