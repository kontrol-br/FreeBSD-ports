# Kontrol-ID 0.6.0 access portal

The Access Portal is disabled by default. Choose internal interfaces for
discovery and HTTP capture, then choose which clients must sign in.

- **Use identification scope from General** follows the IPv4 sources in
  General > Unknown User Fallback each time settings are applied. All networks
  includes routed IPv4 sources. An invalid selection or an IPv6-only list is
  rejected. The saved custom list stays intact.
- **Custom source networks** keeps the independent list used by existing
  installations. Enter IPv4 hosts, CIDRs, ranges or aliases. An empty field
  uses the primary IPv4 subnets of the chosen interfaces.

Outside both required scopes, unknown users remain subject to normal proxy
ACLs and firewall rules. They can open the HTTPS portal voluntarily if DNS
and firewall rules permit it. Such a login creates a proxy session without
granting direct Internet access through the network portal.

Registered IoT devices use their device ID and assigned group on the standard
proxy, including inside the portal scope. The proxy checks the peer IPv4 and
the local address of the selected interface. Reserve the IP in DHCP or set it
statically. In explicit mode the device must send its traffic to the proxy.
The dedicated mobile listener continues to require a portal session.

To exempt a registered device from content filtering while retaining its ID
and group in the access log, add its Device ID to Users > Exception User List.
A matching user ban or client IP ban still blocks the request. Removing the
user exception restores the device group's ACLs on new requests. Client IP
exceptions are evaluated before identification and may log without a user ID.

Inside a captive network, the controller excludes registered devices from
`KID_ACCESS_CAPTURE` (HTTP login redirect) but keeps them in
`KID_ACCESS_PENDING` (direct traffic restrictions). It never adds a device
to `KID_ACCESS_AUTH` based on its registration. A device can therefore report
`captive: false` without holding a network login or receiving direct access.

WAN interfaces and native captive-portal overlaps are
rejected. This first implementation blocks IPv6 on selected interfaces and
rejects interfaces with routed IPv6; use dedicated IPv4 VLANs.

Unauthenticated HTTP requests are redirected to the existing HTTPS login page.
HTTPS requests are blocked rather than impersonated for captive discovery.
DHCP Option 114 advertises `kontrol_id_capport.php`, with the RFC 8908
`application/captive+json` response. Compatible operating systems may open their
login assistant; automatic opening is not guaranteed. A trusted, hostname-valid
API/portal certificate is required. An externally managed DHCP server must
advertise the API URL itself. The native DHCP integration owns only its exact
Option 114 entry and preserves WPAD Option 252 and unrelated custom options.

The portal reuses native local/LDAP authentication, configured authorization
groups, login themes and generic credential-failure messages. AD account names
are normalized within the port; primary-group membership supplements the native
memberOf result. Production LDAP should use a properly trusted TLS transport.

The root-owned session database is separate from the proxy identity cache.
A supervised PHP controller updates PF tables once per second. The kernel
forwards application traffic; this process is not a traffic relay. Logout,
administrative revocation, expiry and a changed observed MAC close associated
PF states. Directly attached sessions are suspended if their recorded neighbor
cannot be verified. Routed subnets use source IP and expiry; this is network
session authorization, not cryptographic physical-device authentication.

Provisioner/WinRM remain supported. Valid identity cache entries may authorize
network access, with at most four background refresh lookups for known enrolled
stations. Manual revocation suppresses automatic reauthorization for 24 hours;
a successful portal login can authorize again. A separate minute watchdog
flushes authorization tables after a stale controller heartbeat if supervision
cannot recover. Normal session expiry is processed every second; catastrophic
controller/supervisor failure therefore has a bounded watchdog recovery window.

In explicit proxy mode, portal login authorizes the user's policy group on the
proxy. Direct traffic follows the administrator's firewall policy. A LAN rule
to This Firewall allows clients to reach the PAC, portal and proxy. Devices
requiring direct access can use a reserved address with a scoped firewall rule.
In transparent mode, the portal's existing public IPv4 pass applies to authorized
sources, subject to earlier quick blocks. Switching to explicit mode clears
connections opened by that portal pass. URL and content ACLs apply to proxied traffic.

Settings participate in the normal configuration backup and XMLRPC paths.
Live sessions are transient, are not synchronized, and are not included in
configuration backups. DHCP ownership remains local to each HA node.

The retired mobile HTTPS-proxy/mTLS listener, registry, GUI and engine patch
were removed. The migration deletes only that feature's managed runtime paths
and obsolete GUI files; the selected inspection CA, portal certificate,
Provisioner WinRM client certificate and domain trust are preserved.

For a staged rollout, test one client inside the required scope and one
outside it. Verify the portal redirect, the authenticated identity in the
access log and the normal ACLs for unidentified clients outside the scope.
