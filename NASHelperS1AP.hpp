#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <iosfwd>
#include <optional>
#include <string>
#include <vector>

#include "NASHelper.hpp"

/// EPS NAS PDU layout helpers for S1AP-carrying NAS (3GPP TS 24.301).
///
/// **Plain NAS message** (item 1 in TS 24.301) consists of:
///   (a) protocol discriminator;
///   (b) EPS bearer identity *or* security header type;
///   (c) procedure transaction identity;
///   (d) message type;
///   (e) other information elements, as required.
/// **EPS bearer identity** and **procedure transaction identity** appear only in messages with protocol discriminator
/// **EPS session management** (ESM, PD = 2). Plain **EMM** uses security header type in the first octet (with (a));
/// there is no bearer or PTI in the plain EMM header before (d).
/// On the wire, (a) and the security-header part of (b) share the **first octet** per TS 24.301 table 9.3.1:
/// **bits 8–5** = security header type; **bits 4–1** = protocol discriminator (bit 1 = LSB). Plain NAS uses security
/// header type `0000` in bits 8–5. EMM PD = 7, ESM PD = 2.
///
/// Plain **EMM**: first octet = (a)+(b) security; second octet = (d); octet 3+ = (e). No (c), no EPS bearer in header.
/// Plain **ESM**: four header octets then (e) — octet 2 adds EPS bearer identity + PD per TS 24.301 figure 9.3.1;
/// octet 3 = (c) PTI; octet 4 = (d).
///
/// **Security-protected NAS message** (item 2, generic): (a) protocol discriminator; (b) security header type; (c)
/// message authentication code; (d) sequence number; (e) **plain NAS message** as in item 1 above. (a) and (b) share
/// the first octet; then four MAC octets, one sequence number octet, then the payload.
///
/// **EMM TRANSPORT message** (TS 24.301): same outer fields (a)–(d) as a security-protected EMM PDU; **(e) optional
/// data container** (not necessarily a plain NAS item 1 starting with PD + security). Use when interpreting DL/UL NAS
/// transport and similar EMM payloads after the sequence number.
class NASHelperS1AP : public NASHelper {
public:
    static constexpr std::uint8_t kProtocolDiscriminatorEpsMobilityManagement = 7;
    static constexpr std::uint8_t kProtocolDiscriminatorEpsSessionManagement = 2;

    static constexpr bool isEpsMobilityManagementNas(std::uint8_t protocolDiscriminator) {
        return protocolDiscriminator == kProtocolDiscriminatorEpsMobilityManagement;
    }

    static constexpr bool isEpsSessionManagementNas(std::uint8_t protocolDiscriminator) {
        return protocolDiscriminator == kProtocolDiscriminatorEpsSessionManagement;
    }

    /// Security header type from octet 1 — **bits 8–5** (high nibble), TS 24.301 table 9.3.1.
    static constexpr std::uint8_t securityHeaderTypeFromOctet1(std::uint8_t firstOctet) {
        return static_cast<std::uint8_t>((firstOctet >> 4) & 0x0FU);
    }

    /// Protocol discriminator from octet 1 — **bits 4–1** (low nibble).
    static constexpr std::uint8_t protocolDiscriminatorFromFirstOctet(std::uint8_t firstOctet) {
        return static_cast<std::uint8_t>(firstOctet & 0x0FU);
    }

    /// Table 9.3.1 codepoints (bits 8–5, binary patterns as in the spec).
    static constexpr std::uint8_t kSecurityHeaderTypePlain = 0;
    static constexpr std::uint8_t kSecurityHeaderTypeIntegrityProtected = 1;
    static constexpr std::uint8_t kSecurityHeaderTypeIntegrityProtectedAndCiphered = 2;
    static constexpr std::uint8_t kSecurityHeaderTypeIntegrityProtectedNewEpsSecurityContext = 3;
    static constexpr std::uint8_t kSecurityHeaderTypeIntegrityProtectedAndCipheredNewEpsSecurityContext = 4;
    static constexpr std::uint8_t kSecurityHeaderTypeIntegrityProtectedPartiallyCiphered = 5;
    static constexpr std::uint8_t kSecurityHeaderTypeEmmTransport = 0x0BU;
    static constexpr std::uint8_t kSecurityHeaderTypeServiceRequest = 0x0CU;

    /// Same as @c kSecurityHeaderTypeIntegrityProtectedNewEpsSecurityContext (NOTE 1: SMC only).
    static constexpr std::uint8_t kSecurityHeaderTypeInnerNasSecurityAlgorithms =
        kSecurityHeaderTypeIntegrityProtectedNewEpsSecurityContext;

    /// NOTE 3 (table 9.3.1): values `1101`–`1111` shall be interpreted as `1100` (SERVICE REQUEST).
    static constexpr std::uint8_t securityHeaderTypeNormalizedTable931(std::uint8_t securityHeaderTypeNibble) {
        if (securityHeaderTypeNibble >= 0x0DU) {
            return kSecurityHeaderTypeServiceRequest;
        }
        return securityHeaderTypeNibble;
    }

    /// TS 24.301 table 9.3.1: ciphered or partially ciphered layouts (apply plain octet layout for parsing when inner
    /// treatment is enabled).
    static constexpr bool securityHeaderTypeIndicatesCipheredNasPayload(std::uint8_t firstOctet) {
        const std::uint8_t t = securityHeaderTypeFromOctet1(firstOctet);
        return t == 2U || t == 4U || t == 5U;
    }

    static constexpr std::uint8_t kEmmMessageTypeAttachRequest = 0x41;
    static constexpr std::uint8_t kEmmMessageTypeAttachAccept = 0x42;

    /// Combined octet after Attach request message type: TS 24.301 9.9.3.14 (EPS attach type, bits 3-1) and 9.9.3.21
    /// (NAS key set identifier, bits 7-5; type of security context flag bit 8).
    static constexpr std::uint8_t epsAttachTypeFromAttachRequestOctet(std::uint8_t octet) {
        return static_cast<std::uint8_t>(octet & 0x07U);
    }

    static constexpr std::uint8_t nasKeySetIdentifierFromAttachRequestOctet(std::uint8_t octet) {
        return static_cast<std::uint8_t>((octet >> 5) & 0x07U);
    }

    static constexpr bool attachRequestTypeOfSecurityContextFlag(std::uint8_t octet) {
        return (octet & 0x80U) != 0U;
    }

    static constexpr std::uint8_t kEmmMessageTypeAuthenticationRequest = 0x52;
    static constexpr std::uint8_t kEmmMessageTypeAuthenticationResponse = 0x53;
    static constexpr std::uint8_t kEmmMessageTypeDetachRequest = 0x45;
    static constexpr std::uint8_t kEmmMessageTypeDetachAccept = 0x46;
    static constexpr std::uint8_t kEmmMessageTypeControlPlaneServiceRequest = 0x4D;
    static constexpr std::uint8_t kEmmMessageTypeServiceAccept = 0x4F;
    static constexpr std::uint8_t kEmmMessageTypeTrackingAreaUpdateRequest = 0x48;
    static constexpr std::uint8_t kEmmMessageTypeTrackingAreaUpdateAccept = 0x49;
    static constexpr std::uint8_t kEmmMessageTypeGutiReallocationCommand = 0x50;

    /// Combined octet after Tracking area update request message type @c 0x48 (TS 24.301 8.2.12.1): EPS update type
    /// 9.9.3.14 (bits 3-1) and NAS key set identifier 9.9.3.21 (bits 7-5; type of security context flag bit 8), same
    /// packing as Attach request @ref epsAttachTypeFromAttachRequestOctet.
    static constexpr std::uint8_t epsUpdateTypeFromTrackingAreaUpdateRequestOctet(std::uint8_t octet) {
        return static_cast<std::uint8_t>(octet & 0x07U);
    }

    static constexpr std::uint8_t nasKeySetIdentifierFromTrackingAreaUpdateRequestOctet(std::uint8_t octet) {
        return static_cast<std::uint8_t>((octet >> 5) & 0x07U);
    }

    static constexpr bool trackingAreaUpdateRequestTypeOfSecurityContextFlag(std::uint8_t octet) {
        return (octet & 0x80U) != 0U;
    }

    /// Octet after Control plane service request message type @c 0x4D (TS 24.301 8.2.33.1): control plane service type
    /// 9.9.3.47 (bits 3-1) and NAS key set identifier 9.9.3.21 (bits 7-5; type of security context flag bit 8), same
    /// packing as Attach request.
    static constexpr std::uint8_t controlPlaneServiceTypeFromControlPlaneServiceRequestOctet(std::uint8_t octet) {
        return epsAttachTypeFromAttachRequestOctet(octet);
    }

    static constexpr std::uint8_t nasKeySetIdentifierFromControlPlaneServiceRequestOctet(std::uint8_t octet) {
        return nasKeySetIdentifierFromAttachRequestOctet(octet);
    }

    static constexpr bool controlPlaneServiceRequestTypeOfSecurityContextFlag(std::uint8_t octet) {
        return attachRequestTypeOfSecurityContextFlag(octet);
    }

    /// Octet after Tracking area update accept message type @c 0x49 (TS 24.301 8.2.13.1): EPS update result 9.9.3.13
    /// (bits 4-1), spare half octet 9.9.2.9 (bits 8-5); same low-nibble / high-nibble split as Identity request.
    static constexpr std::uint8_t epsUpdateResultFromTrackingAreaUpdateAcceptOctet(std::uint8_t octet) {
        return static_cast<std::uint8_t>(octet & 0x0FU);
    }

    static constexpr std::uint8_t trackingAreaUpdateAcceptSpareHalfOctetHighNibble(std::uint8_t octet) {
        return static_cast<std::uint8_t>((octet >> 4) & 0x0FU);
    }

    /// Octet after Attach accept message type @c 0x42 (TS 24.301 8.2.1.1): EPS attach result 9.9.3.4 (bits 4-1), spare
    /// half octet 9.9.2.9 (bits 8-5); same nibble packing as @ref epsUpdateResultFromTrackingAreaUpdateAcceptOctet.
    static constexpr std::uint8_t epsAttachResultFromAttachAcceptOctet(std::uint8_t octet) {
        return static_cast<std::uint8_t>(octet & 0x0FU);
    }

    static constexpr std::uint8_t attachAcceptSpareHalfOctetHighNibble(std::uint8_t octet) {
        return static_cast<std::uint8_t>((octet >> 4) & 0x0FU);
    }

    /// Combined octet after Detach request message type @c 0x45: detach type 9.9.3.7 (bits 3-1) and NAS key set
    /// identifier 9.9.3.21 (bits 7-5; type of security context flag bit 8), same packing as Attach request.
    static constexpr std::uint8_t detachTypeFromDetachRequestOctet(std::uint8_t octet) {
        return static_cast<std::uint8_t>(octet & 0x07U);
    }

    static constexpr std::uint8_t nasKeySetIdentifierFromDetachRequestOctet(std::uint8_t octet) {
        return static_cast<std::uint8_t>((octet >> 5) & 0x07U);
    }

    static constexpr bool detachRequestTypeOfSecurityContextFlag(std::uint8_t octet) {
        return (octet & 0x80U) != 0U;
    }

    /// EPS mobile identity IE value (TS 24.301 9.9.3.12): first **value** octet after LV/TLV length — type of identity
    /// in bits 3–1 (bit 1 = LSB of octet).
    static constexpr std::uint8_t epsMobileIdentityTypeOfIdentityFromFirstValueOctet(std::uint8_t firstValueOctet) {
        return static_cast<std::uint8_t>(firstValueOctet & 0x07U);
    }

    /// Odd/even indication in bit 4: @c true = odd number of identity digits (IMSI/IMEI); @c false = even (or GUTI).
    static constexpr bool epsMobileIdentityOddEvenIndication(std::uint8_t firstValueOctet) {
        return (firstValueOctet & 0x08U) != 0U;
    }

    /// Table 9.9.3.12.1 @c type_of_identity (bits 3–1), value @c 0–7.
    static const char* describeEpsMobileIdentityTypeOfIdentity(std::uint8_t type321);

    /// Decode and print EPS mobile identity **value** octets only (not the IEI). @p indent is prepended to each line.
    static void printEpsMobileIdentityValueBreakdown(std::ostream& os,
                                                     const std::uint8_t* value,
                                                     std::size_t valueLen,
                                                     const char* indent);

    /// First IE octet after Authentication request message type @c 0x52 (TS 24.301 figure 8.2.7.1): NAS key set
    /// identifier ASME 9.9.3.21 (bits 8-5) and spare half octet (bits 4-1).
    static constexpr std::uint8_t nasKeySetIdentifierAsmeFromAuthenticationRequestOctet(std::uint8_t octet) {
        return static_cast<std::uint8_t>((octet >> 5) & 0x07U);
    }

    static constexpr std::uint8_t authenticationRequestSpareHalfOctet(std::uint8_t octet) {
        return static_cast<std::uint8_t>(octet & 0x0FU);
    }

    static constexpr bool authenticationRequestTypeOfSecurityContextFlag(std::uint8_t octet) {
        return (octet & 0x80U) != 0U;
    }

    static constexpr std::uint8_t kEmmMessageTypeIdentityRequest = 0x55;

    /// Octet after Identity request message type @c 0x55 (TS 24.301 9.9.3.17): identity type bits 1-4, spare bits 5-8
    /// (same low-nibble convention as @ref securityHeaderTypeFromOctet1 for the first header octet).
    static constexpr std::uint8_t identityTypeFromIdentityRequestOctet(std::uint8_t octet) {
        return static_cast<std::uint8_t>(octet & 0x0FU);
    }

    static constexpr std::uint8_t identityRequestSpareHalfOctetHighNibble(std::uint8_t octet) {
        return static_cast<std::uint8_t>((octet >> 4) & 0x0FU);
    }

    static constexpr std::uint8_t kEmmMessageTypeIdentityResponse = 0x56;
    static constexpr std::uint8_t kEmmMessageTypeSecurityModeCommand = 0x5D;

    /// Octet after selected NAS security algorithms in EPS Security mode command (TS 24.301 9.9.3.21 + spare): NAS
    /// KSI bits 7-5, type of security context flag bit 8, spare bits 4-1 (same packing as Authentication request).
    static constexpr std::uint8_t nasKeySetIdentifierFromSecurityModeCommandOctet(std::uint8_t octet) {
        return static_cast<std::uint8_t>((octet >> 5) & 0x07U);
    }

    static constexpr std::uint8_t securityModeCommandSpareHalfOctetLowNibble(std::uint8_t octet) {
        return static_cast<std::uint8_t>(octet & 0x0FU);
    }

    static constexpr bool securityModeCommandTypeOfSecurityContextFlag(std::uint8_t octet) {
        return (octet & 0x80U) != 0U;
    }

    static constexpr std::uint8_t kEmmMessageTypeSecurityModeComplete = 0x5E;
    static constexpr std::uint8_t kEmmMessageTypeEmmInformation = 0x61;
    static constexpr std::uint8_t kEmmMessageTypeDownlinkNasTransport = 0x62;
    static constexpr std::uint8_t kEmmMessageTypeUplinkNasTransport = 0x63;
    static constexpr std::uint8_t kEmmMessageTypeDownlinkGenericNasTransport = 0x68;
    static constexpr std::uint8_t kEmmMessageTypeUplinkGenericNasTransport = 0x69;

    /// DL/UL NAS transport (0x62/0x63) and DL/UL generic NAS transport (0x68/0x69), table 9.8.1.
    static constexpr bool isEmmNasTransportMessageType(std::uint8_t messageType) {
        return messageType == kEmmMessageTypeDownlinkNasTransport || messageType == kEmmMessageTypeUplinkNasTransport ||
               messageType == kEmmMessageTypeDownlinkGenericNasTransport ||
               messageType == kEmmMessageTypeUplinkGenericNasTransport;
    }

    static constexpr std::uint8_t nasSecurityAlgorithmsCipheringNibble(std::uint8_t nasSecurityAlgorithmsOctet) {
        return static_cast<std::uint8_t>((nasSecurityAlgorithmsOctet >> 4) & 0x0FU);
    }

    static constexpr std::uint8_t kNasCipheringAlgorithmNullEncryptionNibble = 0;

    static constexpr std::uint8_t nasSecurityAlgorithmsIntegrityNibble(std::uint8_t nasSecurityAlgorithmsOctet) {
        return static_cast<std::uint8_t>(nasSecurityAlgorithmsOctet & 0x0FU);
    }

    NASHelperS1AP() = default;
    ~NASHelperS1AP() override = default;

    void processNasOctetStream(const std::uint8_t* octets,
                               std::size_t octetCount,
                               NasSecurityContextNullEncryptionIndicator nullEncryptionIndicator) override;

    std::vector<NasMobileIdentifierOccurrence> enumerateMobileIdentifiers(
        std::vector<std::uint8_t>& pdu,
        std::optional<NasSecurityContextNullEncryptionIndicator> null_cipher_hint) override;

    NasSecurityContextNullEncryptionIndicator persistedNullEncryptionIndicator() const {
        return persisted_null_encryption_indicator_;
    }

    void setPersistedNullEncryptionIndicator(NasSecurityContextNullEncryptionIndicator indicator) {
        persisted_null_encryption_indicator_ = indicator;
    }

    std::optional<std::uint8_t> persistedNasSecurityAlgorithmsOctet() const {
        return persisted_nas_security_algorithms_octet_;
    }

    /// Parsed plain NAS prefix for item 1. @c extended_protocol_discriminator is field (a). @c octet1 is the first
    /// wire octet: (a) in bits 4–1 and security header type (part of (b)) in bits 8–5 (table 9.3.1). @c octet2 is the second header
    /// octet: for EMM it is (d) message type; for **ESM only** it is EPS bearer identity + PD (figure 9.3.1). @c
    /// procedure_transaction_identity is (c) **for ESM only**, otherwise 0. @c message_type is (d). @c
    /// information_elements / @c information_element_octet_count are (e).
    struct PlainNasPrefix {
        std::uint8_t extended_protocol_discriminator{};
        std::uint8_t octet1{};
        std::uint8_t octet2{};
        std::uint8_t procedure_transaction_identity{};
        std::uint8_t message_type{};
        const std::uint8_t* information_elements{};
        std::size_t information_element_octet_count{};
    };

    /// Outer security-protected NAS: @c extended_protocol_discriminator / @c octet1_security_header /
    /// @c security_header_type reflect (a) and (b); @c message_authentication_code is (c); @c sequence_number is (d);
    /// @c inner_nas_octets / @c inner_nas_octet_count are the octets after (d). For generic item 2, (e) is plain NAS
    /// (item 1). For **EMM TRANSPORT**, (e) is the **optional data container** (same outer (a)–(d)); this struct does
    /// not distinguish the two—callers use message context (e.g. DL/UL NAS transport) when labeling (e).
    struct SecurityProtectedNasEnvelope {
        std::uint8_t extended_protocol_discriminator{};
        std::uint8_t octet1_security_header{};
        std::uint8_t security_header_type{};
        std::array<std::uint8_t, 4> message_authentication_code{};
        std::uint8_t sequence_number{};
        const std::uint8_t* inner_nas_octets{};
        std::size_t inner_nas_octet_count{};
        std::optional<std::uint8_t> preceding_message_nas_security_algorithms_octet{};
        std::optional<NasSecurityContextNullEncryptionIndicator> preceding_message_ciphering_indicator{};
        std::optional<std::uint8_t> inner_nas_security_algorithms_octet{};
        std::optional<NasSecurityContextNullEncryptionIndicator> inner_ciphering_indicator{};
    };

    /// IEI for NAS message container (TLV-E), TS 24.301.
    static constexpr std::uint8_t kIeiNasMessageContainer = 0x27;

    /// Data container IEI in EMM TRANSPORT (TS 24.301 table 8.2.35.1.1); value octets follow the IEI byte in (e).
    static constexpr std::uint8_t kIeiEmmTransportDataContainer = 0x79U;

    /// Parses octets after sequence number for EMM TRANSPORT security header (table 8.2.35.1.1): optional data
    /// container @c kIeiEmmTransportDataContainer plus value (minimum 2 octets total when present); otherwise all
    /// octets are an unparsed tail.
    struct EmmTransportMessageContentParse {
        bool ok{false};
        bool has_data_container{false};
        const std::uint8_t* data_container_value{};
        std::size_t data_container_value_octet_count{};
        const std::uint8_t* unparsed_begin{};
        std::size_t unparsed_octet_count{};
    };

    static bool tryParseEmmTransportMessageContent(const std::uint8_t* octetsAfterSequenceNumber,
                                                   std::size_t octetCount,
                                                   EmmTransportMessageContentParse& out);

    enum class ContainedNasPduKind { Plain, SecurityProtected };

    struct ContainedNasPduParse {
        ContainedNasPduKind kind{};
        PlainNasPrefix plain{};
        SecurityProtectedNasEnvelope secured{};
    };

    static bool tryGetSecurityModeCommandNasSecurityAlgorithmsOctet(const PlainNasPrefix& plain,
                                                                    std::uint8_t& nasSecurityAlgorithmsOctetOut);

    static bool tryParseNasMessageContainerValueWithEmptyContext(const std::uint8_t* valueOctets,
                                                                 std::size_t valueOctetCount,
                                                                 ContainedNasPduParse& out);

    static bool tryParsePlainNasPrefix(const std::uint8_t* octets,
                                       std::size_t octetCount,
                                       PlainNasPrefix& out,
                                       bool innerTreatCipheredSecurityAsPlainLayout = false);

    /// Mandatory fields after Attach request message type (TS 24.301 §8.2.4 / figure 8.2.4.1).
    struct AttachRequestMandatoryFields {
        std::uint8_t eps_attach_type_and_nas_key_set_identifier_octet{};
        const std::uint8_t* eps_mobile_identity_value{};
        std::size_t eps_mobile_identity_value_octet_count{};
        const std::uint8_t* ue_network_capability_value{};
        std::size_t ue_network_capability_value_octet_count{};
        const std::uint8_t* esm_message_container_value{};
        std::size_t esm_message_container_value_octet_count{};
        std::size_t mandatory_total_octets{};
    };

    struct AttachRequestOptionalInformationElement {
        enum class Encoding { Tlv, TvFixed, TvHalfOctetIei };

        std::uint8_t iei{};
        Encoding encoding{Encoding::Tlv};
        /// TV fixed: octets after the IEI byte; TLV: value octets only (not IEI/length); TV half: empty, use @c
        /// tv_half_octet.
        std::vector<std::uint8_t> value{};
        /// Single-octet TV with IEI in bits 8–5 (TS 24.301 type 1 TV).
        std::uint8_t tv_half_octet{};
    };

    struct AttachRequestInformationElementsParse {
        bool ok{false};
        AttachRequestMandatoryFields mandatory{};
        std::vector<AttachRequestOptionalInformationElement> optionals{};
        const std::uint8_t* unparsed_begin{};
        std::size_t unparsed_octet_count{};
    };

    /// Parses Attach request IEs starting at the first octet after message type @c 0x41.
    static bool tryParseAttachRequestInformationElements(const std::uint8_t* informationElements,
                                                         std::size_t informationElementOctetCount,
                                                         AttachRequestInformationElementsParse& out);

    /// Attach accept (TS 24.301 §8.2.1.1); message type @c 0x42.
    struct AttachAcceptMandatoryFields {
        std::uint8_t eps_attach_result_and_spare_octet{};
        std::uint8_t t3412_gprs_timer_3_octet{};
        const std::uint8_t* tai_list_value{};
        std::size_t tai_list_value_octet_count{};
        const std::uint8_t* esm_message_container_value{};
        std::size_t esm_message_container_value_octet_count{};
        std::size_t mandatory_total_octets{};
        /// TAI list LV contents length (9.9.3.33): 6–96 octets; whole LV is 7–97 including length octet.
        static constexpr std::size_t kTaiListContentsMinOctets = 6U;
        static constexpr std::size_t kTaiListContentsMaxOctets = 96U;
    };

    struct AttachAcceptOptionalInformationElement {
        enum class Encoding { Tlv, TlvE, TvFixed, TvHalfOctetIei };

        std::uint8_t iei{};
        Encoding encoding{Encoding::Tlv};
        std::vector<std::uint8_t> value{};
        std::uint8_t tv_half_octet{};
    };

    struct AttachAcceptInformationElementsParse {
        bool ok{false};
        AttachAcceptMandatoryFields mandatory{};
        std::vector<AttachAcceptOptionalInformationElement> optionals{};
        const std::uint8_t* unparsed_begin{};
        std::size_t unparsed_octet_count{};
    };

    /// Parses Attach accept IEs starting at the first octet after message type @c 0x42.
    static bool tryParseAttachAcceptInformationElements(const std::uint8_t* informationElements,
                                                        std::size_t informationElementOctetCount,
                                                        AttachAcceptInformationElementsParse& out);

    /// Mandatory fields after Authentication request message type (TS 24.301 §8.2.7.1).
    struct AuthenticationRequestMandatoryFields {
        std::uint8_t nas_key_set_identifier_asme_and_spare_octet{};
        const std::uint8_t* authentication_parameter_rand{};
        static constexpr std::size_t kAuthenticationParameterRandOctets = 16U;
        const std::uint8_t* authentication_parameter_autn_value{};
        std::size_t authentication_parameter_autn_value_octet_count{};
        std::size_t mandatory_total_octets{};
    };

    struct AuthenticationRequestInformationElementsParse {
        bool ok{false};
        AuthenticationRequestMandatoryFields mandatory{};
        const std::uint8_t* unparsed_begin{};
        std::size_t unparsed_octet_count{};
    };

    /// Parses Authentication request IEs starting at the first octet after message type @c 0x52.
    static bool tryParseAuthenticationRequestInformationElements(const std::uint8_t* informationElements,
                                                                 std::size_t informationElementOctetCount,
                                                                 AuthenticationRequestInformationElementsParse& out);

    /// Mandatory authentication response parameter LV after message type @c 0x53 (TS 24.301 §8.2.8.1): total 5-17
    /// octets (length octet + value).
    struct AuthenticationResponseMandatoryFields {
        const std::uint8_t* authentication_response_parameter_value{};
        std::size_t authentication_response_parameter_value_octet_count{};
        std::size_t mandatory_total_octets{};
        static constexpr std::size_t kLvMinTotalOctets = 5U;
        static constexpr std::size_t kLvMaxTotalOctets = 17U;
    };

    struct AuthenticationResponseInformationElementsParse {
        bool ok{false};
        AuthenticationResponseMandatoryFields mandatory{};
        const std::uint8_t* unparsed_begin{};
        std::size_t unparsed_octet_count{};
    };

    /// Parses Authentication response IEs starting at the first octet after message type @c 0x53.
    static bool tryParseAuthenticationResponseInformationElements(const std::uint8_t* informationElements,
                                                                  std::size_t informationElementOctetCount,
                                                                  AuthenticationResponseInformationElementsParse& out);

    /// Detach accept (TS 24.301 §8.2.10.1.1): no mandatory IEs in (e) after message type @c 0x46. Extra octets, if
    /// any, are left as an unparsed tail (e.g. future optionals).
    struct DetachAcceptInformationElementsParse {
        bool ok{false};
        static constexpr std::size_t kMandatoryInformationElementOctets = 0U;
        const std::uint8_t* unparsed_begin{};
        std::size_t unparsed_octet_count{};
    };

    static bool tryParseDetachAcceptInformationElements(const std::uint8_t* informationElements,
                                                        std::size_t informationElementOctetCount,
                                                        DetachAcceptInformationElementsParse& out);

    /// Mandatory fields after Detach request message type (TS 24.301 §8.2.11.1.1).
    struct DetachRequestMandatoryFields {
        std::uint8_t detach_type_and_nas_key_set_identifier_octet{};
        const std::uint8_t* eps_mobile_identity_value{};
        std::size_t eps_mobile_identity_value_octet_count{};
        std::size_t mandatory_total_octets{};
        static constexpr std::size_t kEpsMobileIdentityLvMinTotalOctets = 5U;
        static constexpr std::size_t kEpsMobileIdentityLvMaxTotalOctets = 12U;
    };

    struct DetachRequestInformationElementsParse {
        bool ok{false};
        DetachRequestMandatoryFields mandatory{};
        const std::uint8_t* unparsed_begin{};
        std::size_t unparsed_octet_count{};
    };

    /// Parses Detach request IEs starting at the first octet after message type @c 0x45.
    static bool tryParseDetachRequestInformationElements(const std::uint8_t* informationElements,
                                                         std::size_t informationElementOctetCount,
                                                         DetachRequestInformationElementsParse& out);

    /// Control plane service request (TS 24.301 §8.2.33.1); message type @c 0x4D.
    struct ControlPlaneServiceRequestMandatoryFields {
        std::uint8_t control_plane_service_type_and_nas_key_set_identifier_octet{};
        std::size_t mandatory_total_octets{};
        static constexpr std::size_t kMandatoryOctetsAfterMessageType = 1U;
    };

    struct ControlPlaneServiceRequestOptionalInformationElement {
        enum class Encoding { Tlv, TlvE, TvHalfOctetIei };

        std::uint8_t iei{};
        Encoding encoding{Encoding::Tlv};
        std::vector<std::uint8_t> value{};
        std::uint8_t tv_half_octet{};
    };

    struct ControlPlaneServiceRequestInformationElementsParse {
        bool ok{false};
        ControlPlaneServiceRequestMandatoryFields mandatory{};
        std::vector<ControlPlaneServiceRequestOptionalInformationElement> optionals{};
        const std::uint8_t* unparsed_begin{};
        std::size_t unparsed_octet_count{};
    };

    static bool tryParseControlPlaneServiceRequestInformationElements(const std::uint8_t* informationElements,
                                                                      std::size_t informationElementOctetCount,
                                                                      ControlPlaneServiceRequestInformationElementsParse&
                                                                          out);

    /// Mandatory fields after Downlink NAS transport message type (TS 24.301 §8.2.12.1).
    struct DownlinkNasTransportMandatoryFields {
        const std::uint8_t* nas_message_container_value{};
        std::size_t nas_message_container_value_octet_count{};
        std::size_t mandatory_total_octets{};
        static constexpr std::size_t kNasMessageContainerLvMinTotalOctets = 3U;
        static constexpr std::size_t kNasMessageContainerLvMaxTotalOctets = 252U;
    };

    struct DownlinkNasTransportInformationElementsParse {
        bool ok{false};
        DownlinkNasTransportMandatoryFields mandatory{};
        const std::uint8_t* unparsed_begin{};
        std::size_t unparsed_octet_count{};
    };

    /// Parses Downlink NAS transport IEs starting at the first octet after message type @c 0x62.
    static bool tryParseDownlinkNasTransportInformationElements(const std::uint8_t* informationElements,
                                                                  std::size_t informationElementOctetCount,
                                                                  DownlinkNasTransportInformationElementsParse& out);

    /// Uplink NAS transport (TS 24.301 §8.2.30.1); message type @c 0x63. Same mandatory NAS message container LV as
    /// downlink @ref DownlinkNasTransportMandatoryFields.
    using UplinkNasTransportMandatoryFields = DownlinkNasTransportMandatoryFields;
    using UplinkNasTransportInformationElementsParse = DownlinkNasTransportInformationElementsParse;

    static bool tryParseUplinkNasTransportInformationElements(const std::uint8_t* informationElements,
                                                              std::size_t informationElementOctetCount,
                                                              UplinkNasTransportInformationElementsParse& out);

    /// Downlink generic NAS transport (TS 24.301 §8.2.31.1); message type @c 0x68.
    struct DownlinkGenericNasTransportMandatoryFields {
        std::uint8_t generic_message_container_type{};
        const std::uint8_t* generic_message_container_value{};
        std::size_t generic_message_container_value_octet_count{};
        std::size_t mandatory_total_octets{};
        /// LV-E for generic message container (9.9.3.43): 2-octet BE length + value; minimum 3 octets for LV-E (≥1 value
        /// octet), per table 8.2.31.1 “3-n”.
        static constexpr std::size_t kGenericMessageContainerLveMinOctets = 3U;
    };

    struct DownlinkGenericNasTransportOptionalInformationElement {
        std::uint8_t iei{};
        std::vector<std::uint8_t> value{};
    };

    struct DownlinkGenericNasTransportInformationElementsParse {
        bool ok{false};
        DownlinkGenericNasTransportMandatoryFields mandatory{};
        std::vector<DownlinkGenericNasTransportOptionalInformationElement> optionals{};
        const std::uint8_t* unparsed_begin{};
        std::size_t unparsed_octet_count{};
    };

    static bool tryParseDownlinkGenericNasTransportInformationElements(const std::uint8_t* informationElements,
                                                                       std::size_t informationElementOctetCount,
                                                                       DownlinkGenericNasTransportInformationElementsParse&
                                                                           out);

    /// Uplink generic NAS transport (TS 24.301 §8.2.32.1); message type @c 0x69. Same IE layout as downlink generic
    /// @ref DownlinkGenericNasTransportMandatoryFields.
    using UplinkGenericNasTransportMandatoryFields = DownlinkGenericNasTransportMandatoryFields;
    using UplinkGenericNasTransportOptionalInformationElement = DownlinkGenericNasTransportOptionalInformationElement;
    using UplinkGenericNasTransportInformationElementsParse = DownlinkGenericNasTransportInformationElementsParse;

    static bool tryParseUplinkGenericNasTransportInformationElements(const std::uint8_t* informationElements,
                                                                     std::size_t informationElementOctetCount,
                                                                     UplinkGenericNasTransportInformationElementsParse& out);

    /// Optional IEs after EMM information message type (TS 24.301 §8.2.13.1); message type @c 0x61.
    struct EmmInformationOptionalInformationElement {
        enum class Encoding { Tlv, TvFixed };

        std::uint8_t iei{};
        Encoding encoding{Encoding::Tlv};
        /// TLV: value octets only. TV: octets after the IEI (length implied by IE).
        std::vector<std::uint8_t> value{};
    };

    struct EmmInformationInformationElementsParse {
        bool ok{false};
        std::vector<EmmInformationOptionalInformationElement> optionals{};
        const std::uint8_t* unparsed_begin{};
        std::size_t unparsed_octet_count{};
    };

    /// Parses EMM information IEs starting at the first octet after message type @c 0x61.
    static bool tryParseEmmInformationInformationElements(const std::uint8_t* informationElements,
                                                        std::size_t informationElementOctetCount,
                                                        EmmInformationInformationElementsParse& out);

    /// GUTI reallocation command (TS 24.301 §8.2.16.1); message type @c 0x50.
    struct GutiReallocationCommandMandatoryFields {
        const std::uint8_t* guti_eps_mobile_identity_value{};
        std::size_t guti_eps_mobile_identity_value_octet_count{};
        std::size_t mandatory_total_octets{};
        /// Mandatory GUTI is LV with total length 12 octets (length octet + 11-octet EPS mobile identity value).
        static constexpr std::size_t kGutiLvTotalOctets = 12U;
    };

    struct GutiReallocationCommandOptionalInformationElement {
        enum class Encoding { Tlv, TvHalfOctetIei };

        std::uint8_t iei{};
        Encoding encoding{Encoding::Tlv};
        std::vector<std::uint8_t> value{};
        std::uint8_t tv_half_octet{};
    };

    struct GutiReallocationCommandInformationElementsParse {
        bool ok{false};
        GutiReallocationCommandMandatoryFields mandatory{};
        std::vector<GutiReallocationCommandOptionalInformationElement> optionals{};
        const std::uint8_t* unparsed_begin{};
        std::size_t unparsed_octet_count{};
    };

    /// Parses GUTI reallocation command IEs starting at the first octet after message type @c 0x50.
    static bool tryParseGutiReallocationCommandInformationElements(const std::uint8_t* informationElements,
                                                                     std::size_t informationElementOctetCount,
                                                                     GutiReallocationCommandInformationElementsParse& out);

    /// Tracking area update request (TS 24.301 §8.2.12.1); message type @c 0x48.
    struct TrackingAreaUpdateRequestMandatoryFields {
        std::uint8_t eps_update_type_and_nas_key_set_identifier_octet{};
        const std::uint8_t* old_guti_eps_mobile_identity_value{};
        std::size_t old_guti_eps_mobile_identity_value_octet_count{};
        std::size_t mandatory_total_octets{};
        /// Old GUTI is EPS mobile identity LV with total length 12 octets (length octet + 11-octet value).
        static constexpr std::size_t kOldGutiLvTotalOctets = 12U;
    };

    struct TrackingAreaUpdateRequestOptionalInformationElement {
        enum class Encoding { Tlv, TvFixed, TvHalfOctetIei };

        std::uint8_t iei{};
        Encoding encoding{Encoding::Tlv};
        std::vector<std::uint8_t> value{};
        std::uint8_t tv_half_octet{};
    };

    struct TrackingAreaUpdateRequestInformationElementsParse {
        bool ok{false};
        TrackingAreaUpdateRequestMandatoryFields mandatory{};
        std::vector<TrackingAreaUpdateRequestOptionalInformationElement> optionals{};
        const std::uint8_t* unparsed_begin{};
        std::size_t unparsed_octet_count{};
    };

    static bool tryParseTrackingAreaUpdateRequestInformationElements(const std::uint8_t* informationElements,
                                                                     std::size_t informationElementOctetCount,
                                                                     TrackingAreaUpdateRequestInformationElementsParse& out);

    /// Tracking area update accept (TS 24.301 §8.2.13.1); message type @c 0x49.
    struct TrackingAreaUpdateAcceptMandatoryFields {
        std::uint8_t eps_update_result_and_spare_octet{};
        std::size_t mandatory_total_octets{};
        static constexpr std::size_t kMandatoryOctetsAfterMessageType = 1U;
    };

    struct TrackingAreaUpdateAcceptOptionalInformationElement {
        enum class Encoding { Tlv, TlvE, TvFixed, TvHalfOctetIei };

        std::uint8_t iei{};
        Encoding encoding{Encoding::Tlv};
        std::vector<std::uint8_t> value{};
        std::uint8_t tv_half_octet{};
    };

    struct TrackingAreaUpdateAcceptInformationElementsParse {
        bool ok{false};
        TrackingAreaUpdateAcceptMandatoryFields mandatory{};
        std::vector<TrackingAreaUpdateAcceptOptionalInformationElement> optionals{};
        const std::uint8_t* unparsed_begin{};
        std::size_t unparsed_octet_count{};
    };

    static bool tryParseTrackingAreaUpdateAcceptInformationElements(const std::uint8_t* informationElements,
                                                                    std::size_t informationElementOctetCount,
                                                                    TrackingAreaUpdateAcceptInformationElementsParse& out);

    /// Identity request (TS 24.301 §8.2.18.1); message type @c 0x55.
    struct IdentityRequestInformationElementsParse {
        bool ok{false};
        std::uint8_t identity_type_and_spare_octet{};
        const std::uint8_t* unparsed_begin{};
        std::size_t unparsed_octet_count{};
    };

    static bool tryParseIdentityRequestInformationElements(const std::uint8_t* informationElements,
                                                           std::size_t informationElementOctetCount,
                                                           IdentityRequestInformationElementsParse& out);

    /// Identity response (TS 24.301 §8.2.19.1); message type @c 0x56. Mandatory mobile identity LV total 4-10 octets.
    struct IdentityResponseInformationElementsParse {
        bool ok{false};
        const std::uint8_t* mobile_identity_value{};
        std::size_t mobile_identity_value_octet_count{};
        std::size_t mandatory_total_octets{};
        static constexpr std::size_t kMobileIdentityLvMinTotalOctets = 4U;
        static constexpr std::size_t kMobileIdentityLvMaxTotalOctets = 10U;
        const std::uint8_t* unparsed_begin{};
        std::size_t unparsed_octet_count{};
    };

    static bool tryParseIdentityResponseInformationElements(const std::uint8_t* informationElements,
                                                              std::size_t informationElementOctetCount,
                                                              IdentityResponseInformationElementsParse& out);

    /// Security mode command (TS 24.301 §8.2.20.1); message type @c 0x5D.
    struct SecurityModeCommandMandatoryFields {
        std::uint8_t selected_nas_security_algorithms_octet{};
        std::uint8_t nas_key_set_identifier_and_spare_octet{};
        const std::uint8_t* replayed_ue_security_capabilities_value{};
        std::size_t replayed_ue_security_capabilities_value_octet_count{};
        std::size_t mandatory_total_octets{};
        static constexpr std::size_t kReplayedUeSecurityCapabilitiesLvMinTotalOctets = 3U;
        static constexpr std::size_t kReplayedUeSecurityCapabilitiesLvMaxTotalOctets = 6U;
    };

    struct SecurityModeCommandOptionalInformationElement {
        enum class Encoding { Tlv, TvFixed, TvHalfOctetIei };

        std::uint8_t iei{};
        Encoding encoding{Encoding::Tlv};
        std::vector<std::uint8_t> value{};
        std::uint8_t tv_half_octet{};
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

    /// Service accept (TS 24.301 §8.2.34.1); message type @c 0x4F. Optional TLV IEs only.
    struct ServiceAcceptOptionalInformationElement {
        std::uint8_t iei{};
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

    /// Security mode complete (TS 24.301 §8.2.21.1); message type @c 0x5E. Optional IEs only.
    struct SecurityModeCompleteOptionalInformationElement {
        enum class Encoding { Tlv, TlvE };

        std::uint8_t iei{};
        Encoding encoding{Encoding::Tlv};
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

    static std::vector<std::string> collectMobileIdentifierLabels(const PlainNasPrefix& plain);

    /// One decoded mobile-identity field (EPS mobile identity value octets only, TS 24.301 9.9.3.12) for summary output.
    struct MobileIdentitySummaryEntry {
        std::string layer;
        std::string field;
        std::string kind;
        std::vector<std::uint8_t> value;
    };

    /// @param layer e.g. @c "plain NAS" or @c "inner plain NAS" (caller supplies).
    static std::vector<MobileIdentitySummaryEntry> collectMobileIdentitySummaries(const PlainNasPrefix& plain,
                                                                                  const std::string& layer);

    struct NasIdentifierRewriteOptions {
        std::uint8_t fill_byte{0};
    };

    /// Redact known EPS mobile identity value fields (9.9.3.12): first value octet layout follows the identity type
    /// (BCD types vs. types with bits 8–5 = 1111); remaining octets use @c options.fill_byte.
    static std::size_t rewriteKnownMobileIdentifiers(std::vector<std::uint8_t>& pdu,
                                                     NASHelperS1AP& securityContextForOuterProtected,
                                                     const NasIdentifierRewriteOptions& options);

    bool tryParseSecurityProtectedNasEnvelope(const std::uint8_t* octets,
                                              std::size_t octetCount,
                                              SecurityProtectedNasEnvelope& out);

    /// EMM names follow TS 24.301 table 9.8.1 (message type item (d), bits 8–1).
    /// @param protocolDiscriminator EMM @ref kProtocolDiscriminatorEpsMobilityManagement or ESM @ref
    /// kProtocolDiscriminatorEpsSessionManagement.
    static const char* describeEpsNasMessageType(std::uint8_t protocolDiscriminator, std::uint8_t messageType);

    /// Short label for table 9.3.1 security header type (bits 8–5). @c nullptr if reserved/unknown.
    static const char* describeEpsSecurityHeaderTypeTable931(std::uint8_t securityHeaderTypeNibble);

    NASHelperS1AP(const NASHelperS1AP&) = default;
    NASHelperS1AP& operator=(const NASHelperS1AP&) = default;
    NASHelperS1AP(NASHelperS1AP&&) = default;
    NASHelperS1AP& operator=(NASHelperS1AP&&) = default;

private:
    void applyCallerNullEncryptionHint(NasSecurityContextNullEncryptionIndicator hint);
    void updatePersistedFromNasSecurityAlgorithmsOctet(std::uint8_t nasSecurityAlgorithmsOctet);

    NasSecurityContextNullEncryptionIndicator persisted_null_encryption_indicator_ =
        NasSecurityContextNullEncryptionIndicator::CipheringDisabled;
    std::optional<std::uint8_t> persisted_nas_security_algorithms_octet_{};

    static constexpr std::size_t kPlainEmmHeaderOctets = 2;
    static constexpr std::size_t kPlainEsmHeaderOctets = 4;
    static constexpr std::size_t kMacOctets = 4;
    static constexpr std::size_t kSecurityProtectedOuterOctets = 1 + kMacOctets + 1;
};
