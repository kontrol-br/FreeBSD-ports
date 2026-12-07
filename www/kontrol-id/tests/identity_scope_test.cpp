#include "../files/kontrol_identity_scope.hpp"
#include <cassert>
#include <sstream>

int main()
{
    using kontrol_identity_scope::policy;
    policy scope;
    assert(scope.requires_identity("192.168.102.10"));
    std::istringstream selected("# generated\nscope=selected\n192.168.101.7/24\n10.0.0.10-10.0.0.20\n2001:db8:101::/64\n192.168.50.4\n192.168.101.10/32\n::ffff:192.168.99.0/120\n");
    assert(scope.load(selected));
    assert(scope.requires_identity("192.168.101.0"));
    assert(scope.requires_identity("192.168.101.255"));
    assert(scope.requires_identity("::ffff:192.168.101.30"));
    assert(scope.requires_identity("192.168.99.31"));
    assert(!scope.requires_identity("192.168.102.10"));
    assert(scope.requires_identity("10.0.0.10"));
    assert(scope.requires_identity("10.0.0.20"));
    assert(!scope.requires_identity("10.0.0.9"));
    assert(!scope.requires_identity("10.0.0.21"));
    assert(scope.requires_identity("2001:db8:101::123"));
    assert(!scope.requires_identity("2001:db8:102::123"));
    assert(scope.requires_identity("192.168.50.4"));
    assert(!scope.requires_identity("192.168.50.5"));
    assert(scope.requires_identity("invalid-source"));
    for (const char *invalid : {"", "scope=selected\n", "scope=selected\n10.0.0.0/garbage\n",
            "scope=selected\n10.0.0.0/33\n", "scope=selected\n10.0.0.2-10.0.0.1\n",
            "scope=selected\n2001:db8::/129\n", "scope=all\n10.0.0.1\n",
            "scope=selected\n10.0.0.1\nscope=all\n"}) {
        policy fallback;
        std::istringstream input(invalid);
        assert(!fallback.load(input));
        assert(fallback.requires_identity("192.168.102.10"));
    }
    std::istringstream all("scope=all\n");
    assert(scope.load(all));
    assert(scope.requires_identity("192.168.102.10"));
    std::istringstream zero("scope=selected\n0.0.0.0/0\n::/0\n");
    assert(scope.load(zero));
    assert(scope.requires_identity("203.0.113.1"));
    assert(scope.requires_identity("2001:db8:ff::1"));
}
