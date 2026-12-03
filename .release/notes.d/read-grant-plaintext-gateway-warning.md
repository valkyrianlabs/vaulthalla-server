### A warning for read grants that name a plain-HTTP gateway

- `vh vault read-grant issue` now warns, in its output and in the log, when the S3 gateway endpoint written into the grant is plain `http://` to a host that is not loopback: recipients would reach the gateway without TLS. Set `vaults.read_grants.gateway_endpoint` to an `https://` URL. Nothing is refused.
