#include "NASHelperNGAP.hpp"
#include "NASHelperS1AP.hpp"
#include "NasMobileIdentifier.hpp"

#include <cctype>
#include <iostream>
#include <string>
#include <vector>

namespace {

int hexNibble(char c) {
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f') {
        return 10 + (c - 'a');
    }
    if (c >= 'A' && c <= 'F') {
        return 10 + (c - 'A');
    }
    return -1;
}

std::vector<std::uint8_t> parseHex(const std::string& s) {
    std::vector<std::uint8_t> out;
    for (std::size_t i = 0; i < s.size(); ++i) {
        if (std::isspace(static_cast<unsigned char>(s[i])) != 0) {
            continue;
        }
        const int hi = hexNibble(s[i]);
        if (hi < 0) {
            continue;
        }
        std::size_t j = i + 1U;
        while (j < s.size() && std::isspace(static_cast<unsigned char>(s[j])) != 0) {
            ++j;
        }
        if (j >= s.size()) {
            break;
        }
        const int lo = hexNibble(s[j]);
        if (lo < 0) {
            break;
        }
        out.push_back(static_cast<std::uint8_t>((hi << 4) | lo));
        i = j;
    }
    return out;
}

bool fail(const char* msg) {
    std::cerr << "FAIL: " << msg << '\n';
    return false;
}

bool test_eps_identity_response_replace() {
    std::vector<std::uint8_t> pdu = parseHex("07 56 08 09 10 20 00 00 00 00 46");
    if (pdu.size() < 3U) {
        return fail("EPS test: parseHex");
    }

    NASHelperS1AP s1ap{};
    std::vector<NasMobileIdentifierOccurrence> occ =
        s1ap.enumerateMobileIdentifiers(pdu, std::nullopt);
    if (occ.size() != 1U) {
        return fail("EPS test: expected one occurrence");
    }
    if (occ[0].length != 8U) {
        return fail("EPS test: length");
    }
    if (occ[0].encoding.wire_format != NasMobileIdentifierWireFormat::EpsMobileIdentityValue) {
        return fail("EPS test: wire format");
    }

    const std::string before = occ[0].decoded_digits;

    std::vector<std::uint8_t> repl(pdu.begin() + static_cast<std::ptrdiff_t>(occ[0].offset),
                                 pdu.begin() + static_cast<std::ptrdiff_t>(occ[0].offset + occ[0].length));
    if (repl.size() < 2U) {
        return fail("EPS test: repl size");
    }
    repl[1] = 0x98U;
    repl[2] = 0x76U;

    std::vector<NasMobileIdentifierReplacement> reps;
    NasMobileIdentifierReplacement r;
    r.occurrence_id = occ[0].occurrence_id;
    r.replacement_octets = std::move(repl);
    reps.push_back(std::move(r));

    std::string err;
    if (!s1ap.applyMobileIdentifierReplacements(pdu, occ, reps, &err)) {
        std::cerr << err << '\n';
        return fail("EPS test: apply");
    }

    occ = s1ap.enumerateMobileIdentifiers(pdu, std::nullopt);
    if (occ.size() != 1U) {
        return fail("EPS test: re-enumerate");
    }
    if (occ[0].decoded_digits == before) {
        return fail("EPS test: digits unchanged after replace");
    }
    return true;
}

bool test_5gs_registration_replace() {
    std::vector<std::uint8_t> pdu =
        parseHex("7e004119000c0102f839f0ff0000000047781001072e08ffffffff00000000");
    if (pdu.empty()) {
        return fail("5GS test: parseHex");
    }

    NASHelperNGAP ngap{};
    std::vector<NasMobileIdentifierOccurrence> occ = ngap.enumerateMobileIdentifiers(pdu, std::nullopt);
    if (occ.empty()) {
        return fail("5GS test: no occurrences");
    }
    if (occ[0].length != 12U) {
        return fail("5GS test: mandatory identity length");
    }
    if (occ[0].encoding.wire_format != NasMobileIdentifierWireFormat::FiveGsMobileIdentityValue) {
        return fail("5GS test: wire format");
    }

    std::vector<std::uint8_t> repl(occ[0].length);
    const std::uint8_t orig0 = pdu[occ[0].offset];
    repl[0] = static_cast<std::uint8_t>((orig0 & 0x0FU) | 0x20U);
    for (std::size_t i = 1; i < repl.size(); ++i) {
        repl[i] = static_cast<std::uint8_t>(0xAAU ^ static_cast<std::uint8_t>(i));
    }

    std::vector<NasMobileIdentifierReplacement> reps;
    reps.push_back(NasMobileIdentifierReplacement{occ[0].occurrence_id, std::move(repl)});
    if (!ngap.applyMobileIdentifierReplacements(pdu, occ, reps, nullptr)) {
        return fail("5GS test: apply");
    }

    occ = ngap.enumerateMobileIdentifiers(pdu, std::nullopt);
    if (occ.empty()) {
        return fail("5GS test: re-enumerate");
    }
    return true;
}

bool test_rewrite_vs_enumerate_security_mode_complete_span() {
    std::vector<std::uint8_t> pdu = parseHex("478439336100075e23093375410904607703f0");
    NASHelperS1AP s1ap_ctx{};

    std::vector<std::uint8_t> copy_enum = pdu;
    std::vector<NasMobileIdentifierOccurrence> occ =
        s1ap_ctx.enumerateMobileIdentifiers(copy_enum, std::nullopt);
    if (occ.size() != 1U) {
        return fail("SMC regression: occurrence count");
    }

    std::vector<std::uint8_t> copy_rewrite = pdu;
    const std::size_t w = NASHelperS1AP::rewriteKnownMobileIdentifiers(
        copy_rewrite, s1ap_ctx, NASHelperS1AP::NasIdentifierRewriteOptions{0xABU});
    if (w == 0U) {
        return fail("SMC regression: rewrite wrote zero");
    }

    const std::size_t off = occ[0].offset;
    const std::size_t len = occ[0].length;
    for (std::size_t i = 1; i < len; ++i) {
        if (copy_rewrite[off + i] != 0xABU) {
            return fail("SMC regression: fill mismatch vs rewrite");
        }
    }
    (void)w;
    return true;
}

}  // namespace

int main() {
    if (!test_eps_identity_response_replace()) {
        return 1;
    }
    if (!test_5gs_registration_replace()) {
        return 1;
    }
    if (!test_rewrite_vs_enumerate_security_mode_complete_span()) {
        return 1;
    }
    std::cout << "nas_mobile_identifier_tests: ok\n";
    return 0;
}
