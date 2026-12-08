# Redfish BMC deploy plugin

The target must expose the Redfish Certificate Service and support PEMchain certificate replacement with an imported private key. The plugin discovers the sole manager and HTTPS certificate unless their resource URIs are configured. Session authentication is the default. HTTP Basic authentication and graceful restart can be enabled separately.

[Product documentation](https://www.dmtf.org/sites/default/files/standards/documents/DSP2059_1.2.0.pdf) · [acme.sh deployment script](https://github.com/acmesh-official/acme.sh/blob/3f3e0b45fe322fe075e1bf3608d039ce445b88a9/deploy/redfish.sh) · [Logo source](https://dmtf10a.secondrisedx.com/about/policies)
