#include "../files/kontrol_portal.hpp"
#include <cassert>
#include <iostream>
int main() {
    const std::string p = "https://portal.example.test/kontrol_id_portal.php";
    using kontrol_portal::is_request;
    assert(is_request(p, p, false));
    assert(is_request(p + "?url=https%3A%2F%2Fexample.com", p, false));
    assert(is_request("https://PORTAL.EXAMPLE.TEST:443/kontrol_id_portal.php", p, false));
    assert(is_request("https://portal.example.test:443", p, true));
    assert(!is_request("http://portal.example.test/kontrol_id_portal.php", p, false));
    assert(!is_request("https://portal.example.test:8443", p, true));
    assert(!is_request("https://portal.example.test.evil.test/kontrol_id_portal.php", p, false));
    assert(!is_request("https://portal.example.test@evil.test/kontrol_id_portal.php", p, false));
    assert(!is_request(p + ".other", p, false));
    assert(!is_request("https://portal.example.test/other", p, false));
    assert(kontrol_portal::encode("https://example.com/a?b=1&c=2") ==
        "https%3A%2F%2Fexample%2Ecom%2Fa%3Fb%3D1%26c%3D2");
    std::cout << "Portal URL and redirect encoding tests passed\n";
}
