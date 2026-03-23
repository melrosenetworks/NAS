#include "NASHelperS1AP.hpp"

bool NASHelperS1AP::tryParseEmmTransportMessageContent(const std::uint8_t* const octetsAfterSequenceNumber,
                                                       const std::size_t octetCount,
                                                       EmmTransportMessageContentParse& out) {
    out = EmmTransportMessageContentParse{};

    if (octetCount == 0U) {
        out.ok = true;
        return true;
    }
    if (octetsAfterSequenceNumber == nullptr) {
        return false;
    }

    if (octetCount >= 2U && octetsAfterSequenceNumber[0] == kIeiEmmTransportDataContainer) {
        out.has_data_container = true;
        out.data_container_value = octetsAfterSequenceNumber + 1U;
        out.data_container_value_octet_count = octetCount - 1U;
        out.unparsed_begin = octetsAfterSequenceNumber + octetCount;
        out.unparsed_octet_count = 0U;
    } else {
        out.has_data_container = false;
        out.unparsed_begin = octetsAfterSequenceNumber;
        out.unparsed_octet_count = octetCount;
    }

    out.ok = true;
    return true;
}
