#include "Native/henge-ios-jit.h"
#include "Native/henge-vm.h"
#include "Native/henge-tl.h"
#include "Native/HuskRPPairing.h"
#include "hvsparse.h"
#include <stddef.h>
#include <stdint.h>
#include "../HengeJITHelper/HengeEMProxy.h"
int32_t henge_pilot_run(const uint8_t *bytes, size_t len, uint16_t port, const char *host,
                        const char *op, uint64_t size, const char *path, const char *bid, const char *hash, const char *nonce,
                        const char *previous, const char *candidate, char *out, size_t cap);
