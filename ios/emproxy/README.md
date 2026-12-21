# EMProxy for Henge's built-in JIT helper

The helper answers the stock SideStore or Loopback WireGuard profile on
127.0.0.1 UDP port 51820. The iPad's existing WireGuard tunnel needs to be on.
Use the normal pairing and JIT setup, keeping the HengeJITHelper app extension.
The app does not import or change a VPN profile.

The worker runs in the helper process, independently of the app it debugs.
Only a live utun interface with the standard 10.7.0.10 address opts in.
Other routes use the original helper. A busy UDP port is left alone. The
helper sends a random echo through the tunnel to its own ephemeral socket
before asking StikJIT to prepare or attach. A working external proxy is
reused. The readiness budget is about 6.5 seconds. The helper joins its
own worker on return, including errors. A DDI cache reset does not start it.

Look for "Henge EMProxy v1" in Henge's helper reply. "internal ready" is the
standalone test, "external ready" means another app still owns the endpoint.
If the endpoint is held without replies, close SideStore and retry. If the
tunnel is unresponsive, toggle the WireGuard profile off and on, then retry.
A successful JIT log should also report a clean detach. Afterward SideStore
can use the endpoint again for refreshes.

## Building and tests

The IPA packaging script invokes bash scripts/build_emproxy.sh from ios.
For direct Xcode builds, run that command before xcodegen. It needs stable
Rust with the aarch64-apple-ios target, Git, Python 3, Xcode and network
access for the first build. Keep the generated Cargo.lock with the patch
when committing. No new entitlement, VPN extension or background mode.

The WireGuard protocol is provided by Cloudflare BoringTun 0.7.1
(https://github.com/cloudflare/boringtun). Profile interoperability data
comes from https://github.com/jkcoxson/em_proxy at
f7104143278a907305103de848dadbb4189fa7ea. The stock keys are intentionally
public and provide no identity assurance. The endpoint is localhost only.
Only IPv4 traffic from 10.7.0.10 to 10.7.0.1 can be reflected. The standard
client test key is used only by the local test target. No pairing bytes,
packet contents or key material are printed.

The macOS native tests cover the request lifecycle, packet bounds,
address restrictions, real WireGuard peers over local UDP, helper restart
with a live client and immediate rebinding. They do not replace a physical
device check with WireGuard and Henge installed.
