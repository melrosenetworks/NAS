#include "NASHelperS1AP.hpp"

bool NASHelperS1AP::tryParseDetachAcceptInformationElements(const std::uint8_t* const informationElements,
                                                            const std::size_t informationElementOctetCount,
                                                            DetachAcceptInformationElementsParse& out) {
    out = DetachAcceptInformationElementsParse{};

    if (informationElementOctetCount > 0U && informationElements == nullptr) {
        return false;
    }

    out.unparsed_begin = informationElementOctetCount > 0U ? informationElements : nullptr;
    out.unparsed_octet_count = informationElementOctetCount;
    out.ok = true;
    return true;
}
