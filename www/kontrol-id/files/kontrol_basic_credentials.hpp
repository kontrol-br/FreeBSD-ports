#ifndef KONTROL_BASIC_CREDENTIALS_HPP
#define KONTROL_BASIC_CREDENTIALS_HPP

#include <sys/types.h>
#include <netinet/in.h>
#include <arpa/nameser.h>
#include <resolv.h>
#include <string>

inline std::string decode_basic_credentials(const std::string &header_value)
{
    // A Basic token encodes up to 255 username bytes, a colon and 4096 password bytes.
    const std::size_t max_bytes = 255 + 1 + 4096;
    const auto first = header_value.find_first_not_of(" \t");
    const auto last = header_value.find_last_not_of(" \t\r\n");
    if (last == std::string::npos || last < first || last - first + 1 > 4 * ((max_bytes + 2) / 3))
        return {};
    const std::string token = header_value.substr(first, last - first + 1);
    if (token.find_first_of(" \t\r\n\0", 0, 5) != std::string::npos)
        return {};

    unsigned char bytes[max_bytes + 1];
    const int size = b64_pton(token.c_str(), bytes, sizeof(bytes));
    if (size <= 0 || static_cast<std::size_t>(size) > max_bytes)
        return {};
    std::string credentials(reinterpret_cast<const char *>(bytes), size);
    return credentials.find('\0') == std::string::npos ? credentials : std::string();
}

#endif
