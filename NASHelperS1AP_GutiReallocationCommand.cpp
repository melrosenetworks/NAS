#include "NASHelperS1AP.hpp"

#include <utility>

namespace {

bool appendTlvOptional(const std::uint8_t* ie,
                       std::size_t n,
                       std::size_t& i,
                       std::uint8_t expectedIei,
                       std::size_t minTotalOctets,
                       std::size_t maxTotalOctets,
                       NASHelperS1AP::GutiReallocationCommandInformationElementsParse& out) {
    if (i + 2U > n || ie[i] != expectedIei) {
        return false;
    }
    const std::uint8_t len = ie[i + 1];
    const std::size_t chunk = 2U + static_cast<std::size_t>(len);
    if (chunk < minTotalOctets || chunk > maxTotalOctets || i + chunk > n) {
        return false;
    }
    NASHelperS1AP::GutiReallocationCommandOptionalInformationElement opt{};
    opt.iei = expectedIei;
    opt.encoding = NASHelperS1AP::GutiReallocationCommandOptionalInformationElement::Encoding::Tlv;
    opt.value.assign(ie + i + 2U, ie + i + chunk);
    out.optionals.push_back(std::move(opt));
    i += chunk;
    return true;
}

bool appendHalfOctetTvOptional(std::uint8_t b,
                               std::size_t& i,
                               NASHelperS1AP::GutiReallocationCommandInformationElementsParse& out) {
    NASHelperS1AP::GutiReallocationCommandOptionalInformationElement opt{};
    opt.iei = static_cast<std::uint8_t>(b & 0xF0U);
    opt.encoding = NASHelperS1AP::GutiReallocationCommandOptionalInformationElement::Encoding::TvHalfOctetIei;
    opt.tv_half_octet = b;
    out.optionals.push_back(std::move(opt));
    i += 1U;
    return true;
}

/// TS 24.301 type 1 TV: IEI in bits 8-5; table 8.2.16.1 optional @c B- (UE radio capability ID deletion indication).
bool isGutiReallocationCommandHalfOctetType1Tv(std::uint8_t b) {
    return (b >> 4U) == 0x0BU;
}

}  // namespace

bool NASHelperS1AP::tryParseGutiReallocationCommandInformationElements(
    const std::uint8_t* const informationElements,
    const std::size_t informationElementOctetCount,
    GutiReallocationCommandInformationElementsParse& out) {
    out = GutiReallocationCommandInformationElementsParse{};

    if (informationElements == nullptr ||
        informationElementOctetCount < GutiReallocationCommandMandatoryFields::kGutiLvTotalOctets) {
        return false;
    }

    const std::uint8_t gutiLen = informationElements[0];
    if (gutiLen + 1U != GutiReallocationCommandMandatoryFields::kGutiLvTotalOctets) {
        return false;
    }

    out.mandatory.guti_eps_mobile_identity_value = informationElements + 1U;
    out.mandatory.guti_eps_mobile_identity_value_octet_count = static_cast<std::size_t>(gutiLen);
    out.mandatory.mandatory_total_octets = GutiReallocationCommandMandatoryFields::kGutiLvTotalOctets;

    std::size_t i = GutiReallocationCommandMandatoryFields::kGutiLvTotalOctets;
    while (i < informationElementOctetCount) {
        const std::uint8_t b = informationElements[i];
        bool consumed = false;

        switch (b) {
            case 0x54U:
                consumed =
                    appendTlvOptional(informationElements, informationElementOctetCount, i, 0x54U, 8U, 98U, out);
                break;
            case 0x65U:
                consumed =
                    appendTlvOptional(informationElements, informationElementOctetCount, i, 0x65U, 4U, 4U, out);
                break;
            case 0x66U:
                consumed = appendTlvOptional(informationElements, informationElementOctetCount, i, 0x66U, 3U,
                                              257U, out);
                break;
            case 0x20U:
                consumed =
                    appendTlvOptional(informationElements, informationElementOctetCount, i, 0x20U, 2U, 5U, out);
                break;
            default:
                break;
        }

        if (consumed) {
            continue;
        }

        if (isGutiReallocationCommandHalfOctetType1Tv(b)) {
            appendHalfOctetTvOptional(b, i, out);
            continue;
        }

        break;
    }

    out.unparsed_begin = informationElements + i;
    out.unparsed_octet_count = informationElementOctetCount - i;
    out.ok = true;
    return true;
}
