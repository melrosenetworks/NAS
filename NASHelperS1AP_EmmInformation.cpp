#include "NASHelperS1AP.hpp"

#include <utility>

namespace {

bool appendTlvOptional(const std::uint8_t* ie,
                       std::size_t n,
                       std::size_t& i,
                       std::uint8_t expectedIei,
                       NASHelperS1AP::EmmInformationInformationElementsParse& out) {
    if (i + 2U > n || ie[i] != expectedIei) {
        return false;
    }
    const std::uint8_t len = ie[i + 1];
    if (i + 2U + static_cast<std::size_t>(len) > n || len == 0U) {
        return false;
    }
    NASHelperS1AP::EmmInformationOptionalInformationElement opt{};
    opt.iei = expectedIei;
    opt.encoding = NASHelperS1AP::EmmInformationOptionalInformationElement::Encoding::Tlv;
    opt.value.assign(ie + i + 2U, ie + i + 2U + static_cast<std::size_t>(len));
    out.optionals.push_back(std::move(opt));
    i += 2U + static_cast<std::size_t>(len);
    return true;
}

bool appendTvFixedOptional(const std::uint8_t* ie,
                           std::size_t n,
                           std::size_t& i,
                           std::uint8_t expectedIei,
                           std::size_t totalOctets,
                           NASHelperS1AP::EmmInformationInformationElementsParse& out) {
    if (i + totalOctets > n || ie[i] != expectedIei) {
        return false;
    }
    NASHelperS1AP::EmmInformationOptionalInformationElement opt{};
    opt.iei = expectedIei;
    opt.encoding = NASHelperS1AP::EmmInformationOptionalInformationElement::Encoding::TvFixed;
    if (totalOctets > 1U) {
        opt.value.assign(ie + i + 1U, ie + i + totalOctets);
    }
    out.optionals.push_back(std::move(opt));
    i += totalOctets;
    return true;
}

}  // namespace

bool NASHelperS1AP::tryParseEmmInformationInformationElements(const std::uint8_t* const informationElements,
                                                               const std::size_t informationElementOctetCount,
                                                               EmmInformationInformationElementsParse& out) {
    out = EmmInformationInformationElementsParse{};

    if (informationElementOctetCount == 0U) {
        out.ok = true;
        return true;
    }
    if (informationElements == nullptr) {
        return false;
    }

    std::size_t i = 0U;
    while (i < informationElementOctetCount) {
        const std::uint8_t b = informationElements[i];
        bool consumed = false;

        switch (b) {
            case 0x43U:
            case 0x45U:
                consumed = appendTlvOptional(informationElements, informationElementOctetCount, i, b, out);
                break;
            case 0x46U:
                consumed = appendTvFixedOptional(informationElements, informationElementOctetCount, i, 0x46U, 2U, out);
                break;
            case 0x47U:
                consumed = appendTvFixedOptional(informationElements, informationElementOctetCount, i, 0x47U, 8U, out);
                break;
            case 0x49U:
                consumed = appendTlvOptional(informationElements, informationElementOctetCount, i, 0x49U, out);
                break;
            default:
                break;
        }

        if (consumed) {
            continue;
        }

        break;
    }

    out.unparsed_begin = informationElements + i;
    out.unparsed_octet_count = informationElementOctetCount - i;
    out.ok = true;
    return true;
}
