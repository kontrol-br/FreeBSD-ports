#ifndef KONTROL_PORTAL_HPP
#define KONTROL_PORTAL_HPP

#include <algorithm>
#include <cctype>
#include <string>

namespace kontrol_portal {
struct url {
    std::string scheme, authority, path;
    bool valid = false;
};

inline url parse(const std::string &value) {
    url out;
    const size_t separator = value.find("://");
    if (separator == std::string::npos)
        return out;
    out.scheme = value.substr(0, separator);
    std::transform(out.scheme.begin(), out.scheme.end(), out.scheme.begin(),
        [](unsigned char c) { return std::tolower(c); });
    if (out.scheme != "http" && out.scheme != "https")
        return out;
    const size_t start = separator + 3;
    const size_t end = value.find_first_of("/?#", start);
    out.authority = value.substr(start, end == std::string::npos ? end : end - start);
    if (out.authority.empty() || out.authority.find_first_of("@\\\r\n\t ") != std::string::npos)
        return out;
    std::transform(out.authority.begin(), out.authority.end(), out.authority.begin(),
        [](unsigned char c) { return std::tolower(c); });
    const std::string port = out.scheme == "https" ? ":443" : ":80";
    if (out.authority.size() > port.size() &&
        out.authority.compare(out.authority.size() - port.size(), port.size(), port) == 0)
        out.authority.erase(out.authority.size() - port.size());
    out.path = "/";
    if (end != std::string::npos && value[end] == '/')
        out.path = value.substr(end, value.find_first_of("?#", end) - end);
    out.valid = true;
    return out;
}

inline bool is_request(const std::string &requested, const std::string &portal, bool connect) {
    const url actual = parse(requested), expected = parse(portal);
    return actual.valid && expected.valid && actual.scheme == expected.scheme &&
        actual.authority == expected.authority && (connect || actual.path == expected.path);
}

inline std::string encode(const std::string &value) {
    static const char hex[] = "0123456789ABCDEF";
    std::string out;
    out.reserve(value.size());
    for (unsigned char c : value) {
        if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9'))
            out += c;
        else {
            out += '%'; out += hex[c >> 4]; out += hex[c & 15];
        }
    }
    return out;
}
}
#endif
