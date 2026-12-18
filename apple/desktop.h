/* Pure-Rust hiddify-core desktop C-ABI header (compatible with ffigen & desktop callers). */

#ifndef HIDDIFY_CORE_DESKTOP_H
#define HIDDIFY_CORE_DESKTOP_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

extern char* parseCli(int argc, char** argv);
extern void cleanup(void);
extern char* setup(char* baseDir, char* workingDir, char* tempDir, int mode, char* listen, char* secret, long long statusPort, uint8_t debug);
extern void freeString(char* str);
extern char* start(char* configPath, uint8_t disableMemoryLimit);
extern char* stop(void);
extern char* restart(char* configPath, uint8_t disableMemoryLimit);
extern char* GetServerPublicKey(void);
extern char* AddGrpcClientPublicKey(char* clientPublicKey);
extern void closeGrpc(int mode);
extern char* StartCoreGrpcServer(char* listenAddress);

#ifdef __cplusplus
}
#endif

#endif /* HIDDIFY_CORE_DESKTOP_H */
