#include "../files/kontrol_basic_credentials.hpp"
#include <cassert>

int main()
{
    assert(decode_basic_credentials("dTpw\r") == "u:p");
    assert(decode_basic_credentials("dTpwYQ==\r") == "u:pa");
    assert(decode_basic_credentials("dTpwYWI=\r") == "u:pab");
    assert(decode_basic_credentials(" dTpwOmFi\t") == "u:p:ab");
    assert(decode_basic_credentials("dTpw\ndTpw").empty());
    assert(decode_basic_credentials("dTpwY===").empty());
    assert(decode_basic_credentials("dTpwAA==").empty());

    for (std::size_t length : {4350, 4351, 4352, 4353}) {
        const std::string input = "u:" + std::string(length - 2, 'a');
        char token[6000];
        assert(b64_ntop(reinterpret_cast<const unsigned char *>(input.data()),
                        input.size(), token, sizeof(token)) > 0);
        assert(decode_basic_credentials(token) == (length <= 4352 ? input : ""));
    }
}
