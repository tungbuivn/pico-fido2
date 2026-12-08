# Local patches applied to vendored SDKs

`pico-sdk` and `pico-sdk/lib/tinyusb` are plain upstream checkouts (not forks
owned by this project), so the fix below cannot be pushed to them. It is kept
here as a patch and must be applied after fetching the submodules.

## 0001-rp2040-dcd-reset-endpoint-state-on-open.patch

Target: `pico-sdk/lib/tinyusb` (path `src/portable/raspberrypi/rp2040/dcd_rp2040.c`)

`hw_endpoint_init()` did not clear the transfer state of an endpoint, while
`hw_endpoint_xfer_start()` refuses to start a transfer as long as `active` is
set and only `hw_endpoint_reset_transfer()` clears it (i.e. on completion).
After a USB bus reset - which the host performs before re-configuring - the
previously armed transfer never completes, so every later arm on that endpoint
is silently dropped and the endpoint NAKs forever. The CTAPHID interface then
never receives a packet even though the descriptor is correct and the endpoint
appears "armed" in the DPRAM.

Apply with:

```
cd pico-sdk/lib/tinyusb
git apply ../../../patches/0001-rp2040-dcd-reset-endpoint-state-on-open.patch
```
