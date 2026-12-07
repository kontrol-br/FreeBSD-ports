// Source-network scope for the native Kontrol-ID identity policy.
// Parsed once per policy snapshot; request matching performs no I/O.
#ifndef KONTROL_IDENTITY_SCOPE_HPP
#define KONTROL_IDENTITY_SCOPE_HPP

#include <algorithm>
#include <array>
#include <cctype>
#include <cstdint>
#include <istream>
#include <string>
#include <vector>
#include <sys/socket.h>
#include <arpa/inet.h>

namespace kontrol_identity_scope {

struct address {
    int family;
    std::array<unsigned char, 16> bytes;
};

inline bool parse_address(const std::string &text, address &out)
{
    out.bytes.fill(0);
    out.family = AF_INET;
    if (inet_pton(AF_INET, text.c_str(), out.bytes.data()) == 1)
        return true;
    out.family = AF_INET6;
    if (inet_pton(AF_INET6, text.c_str(), out.bytes.data()) != 1)
        return false;
    // The socket layer may present an IPv4 client as an IPv6-mapped address.
    const unsigned char mapped[12] = {0,0,0,0,0,0,0,0,0,0,255,255};
    if (std::equal(mapped, mapped + 12, out.bytes.begin())) {
        std::copy(out.bytes.begin() + 12, out.bytes.end(), out.bytes.begin());
        std::fill(out.bytes.begin() + 4, out.bytes.end(), 0);
        out.family = AF_INET;
    }
    return true;
}

struct address_range {
    address first;
    address last;
};

class policy {
public:
    policy() : selected(false) {}

private:
    bool add(const std::string &entry)
    {
        address_range range;
        const std::size_t dash = entry.find('-');
        const std::size_t slash = entry.find('/');
        if (dash != std::string::npos) {
            if (slash != std::string::npos ||
                !parse_address(entry.substr(0, dash), range.first) ||
                !parse_address(entry.substr(dash + 1), range.last) ||
                range.first.family != range.last.family ||
                range.last.bytes < range.first.bytes)
                return false;
        } else {
            if (!parse_address(entry.substr(0, slash), range.first))
                return false;
            range.last = range.first;
            if (slash != std::string::npos) {
                const std::string value = entry.substr(slash + 1);
                if (value.empty() || value.size() > 3 ||
                    !std::all_of(value.begin(), value.end(),
                        [](unsigned char c) { return std::isdigit(c); }))
                    return false;
                unsigned int prefix = 0;
                for (char digit : value)
                    prefix = prefix * 10 + digit - '0';
                if (range.first.family == AF_INET && entry.substr(0, slash).find(':') != std::string::npos) {
                    if (prefix < 96 || prefix > 128)
                        return false;
                    prefix -= 96;
                }
                const unsigned int bits = range.first.family == AF_INET ? 32 : 128;
                if (prefix > bits)
                    return false;
                for (unsigned int bit = prefix; bit < bits; ++bit) {
                    const unsigned char mask = 1u << (7 - bit % 8);
                    range.first.bytes[bit / 8] &= ~mask;
                    range.last.bytes[bit / 8] |= mask;
                }
            }
        }
        ranges.push_back(range);
        return true;
    }

public:
    bool requires_identity(const std::string &source) const
    {
        if (!selected)
            return true;
        address candidate;
        if (!parse_address(source, candidate))
            return true;
        auto found = std::upper_bound(ranges.begin(), ranges.end(), candidate,
            [](const address &a, const address_range &b) {
                return a.family < b.first.family ||
                    (a.family == b.first.family && a.bytes < b.first.bytes);
            });
        if (found == ranges.begin())
            return false;
        --found;
        return candidate.family == found->first.family &&
            !(found->last.bytes < candidate.bytes);
    }

    // Missing/malformed policy must retain the historical all-networks rule.
    bool load(std::istream &input)
    {
        policy next;
        bool mode_seen = false;
        std::string line;
        while (std::getline(input, line)) {
            const std::size_t comment = line.find('#');
            if (comment != std::string::npos)
                line.erase(comment);
            const std::size_t first = line.find_first_not_of(" \t\r");
            if (first == std::string::npos)
                continue;
            line = line.substr(first, line.find_last_not_of(" \t\r") - first + 1);
            if (!mode_seen) {
                if (line != "scope=all" && line != "scope=selected")
                    return false;
                next.selected = line == "scope=selected";
                mode_seen = true;
            } else if (!next.selected || next.ranges.size() >= 8192 || !next.add(line)) {
                return false;
            }
        }
        if (!input.eof() || !mode_seen || (next.selected && next.ranges.empty()))
            return false;
        std::sort(next.ranges.begin(), next.ranges.end(),
            [](const address_range &a, const address_range &b) {
                return a.first.family < b.first.family ||
                    (a.first.family == b.first.family && a.first.bytes < b.first.bytes);
            });
        std::vector<address_range> merged;
        for (const address_range &range : next.ranges) {
            if (!merged.empty() && merged.back().first.family == range.first.family &&
                !(merged.back().last.bytes < range.first.bytes)) {
                if (merged.back().last.bytes < range.last.bytes)
                    merged.back().last = range.last;
            } else {
                merged.push_back(range);
            }
        }
        next.ranges.swap(merged);
        *this = next;
        return true;
    }

private:
    bool selected;
    std::vector<address_range> ranges;
};

} // namespace kontrol_identity_scope
#endif
