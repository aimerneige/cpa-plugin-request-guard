// Command request-guard is a CLIProxyAPI v8 dynamic-library plugin.
// Build it with -buildmode=c-shared; see README.md.
package main

/*
#include <stdint.h>
#include <stdlib.h>

typedef struct {
	void* ptr;
	size_t len;
} cliproxy_buffer;

typedef int (*cliproxy_host_call_fn)(void*, const char*, const uint8_t*, size_t, cliproxy_buffer*);
typedef void (*cliproxy_host_free_fn)(void*, size_t);

typedef struct {
	uint32_t abi_version;
	void* host_ctx;
	cliproxy_host_call_fn call;
	cliproxy_host_free_fn free_buffer;
} cliproxy_host_api;

typedef int (*cliproxy_plugin_call_fn)(char*, uint8_t*, size_t, cliproxy_buffer*);
typedef void (*cliproxy_plugin_free_fn)(void*, size_t);
typedef void (*cliproxy_plugin_shutdown_fn)(void);

typedef struct {
	uint32_t abi_version;
	cliproxy_plugin_call_fn call;
	cliproxy_plugin_free_fn free_buffer;
	cliproxy_plugin_shutdown_fn shutdown;
} cliproxy_plugin_api;

extern int requestGuardCall(char*, uint8_t*, size_t, cliproxy_buffer*);
extern void requestGuardFree(void*, size_t);
extern void requestGuardShutdown(void);

// The host keeps its cliproxy_host_api allocated for the lifetime of the
// loaded library, so the copied function pointers stay valid.
static cliproxy_host_api request_guard_host;

static void request_guard_set_host(const cliproxy_host_api* host) {
	if (host != NULL) {
		request_guard_host = *host;
	}
}

static int request_guard_host_call(const char* method, const uint8_t* req, size_t len, cliproxy_buffer* resp) {
	if (request_guard_host.call == NULL) {
		return -1;
	}
	return request_guard_host.call(request_guard_host.host_ctx, method, req, len, resp);
}

static void request_guard_host_free(void* ptr, size_t len) {
	if (ptr != NULL && request_guard_host.free_buffer != NULL) {
		request_guard_host.free_buffer(ptr, len);
	}
}
*/
import "C"

import (
	"encoding/json"
	"fmt"
	"os"
	"sync/atomic"
	"time"
	"unsafe"

	"cpa-plugin-request-guard/internal/guard"

	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginabi"
)

var (
	hostReady atomic.Bool
	service   = guard.NewService(logEvent)
)

func main() {}

//export cliproxy_plugin_init
func cliproxy_plugin_init(host *C.cliproxy_host_api, plugin *C.cliproxy_plugin_api) C.int {
	if plugin == nil {
		return 1
	}
	if host != nil && host.call != nil {
		C.request_guard_set_host(host)
	}
	plugin.abi_version = C.uint32_t(pluginabi.ABIVersion)
	plugin.call = C.cliproxy_plugin_call_fn(C.requestGuardCall)
	plugin.free_buffer = C.cliproxy_plugin_free_fn(C.requestGuardFree)
	plugin.shutdown = C.cliproxy_plugin_shutdown_fn(C.requestGuardShutdown)
	return 0
}

//export requestGuardCall
func requestGuardCall(method *C.char, request *C.uint8_t, requestLen C.size_t, response *C.cliproxy_buffer) C.int {
	if response != nil {
		response.ptr = nil
		response.len = 0
	}
	if method == nil {
		return 1
	}
	var body []byte
	if request != nil && requestLen > 0 {
		body = C.GoBytes(unsafe.Pointer(request), C.int(requestLen))
	}
	name := C.GoString(method)
	if name == pluginabi.MethodPluginRegister {
		// Host callbacks are available once the host starts calling the plugin.
		hostReady.Store(true)
	}
	out, ok := service.Handle(name, body)
	if response != nil && len(out) > 0 {
		response.ptr = C.CBytes(out)
		response.len = C.size_t(len(out))
	}
	if !ok {
		return 1
	}
	return 0
}

//export requestGuardFree
func requestGuardFree(ptr unsafe.Pointer, _ C.size_t) {
	if ptr != nil {
		C.free(ptr)
	}
}

//export requestGuardShutdown
func requestGuardShutdown() {
	hostReady.Store(false)
}

type hostLogRequest struct {
	Level   string         `json:"level"`
	Message string         `json:"message"`
	Fields  map[string]any `json:"fields,omitempty"`
}

var hostLogMethod = C.CString(pluginabi.MethodHostLog)

// logEvent sends a structured entry to the CLIProxyAPI log (host.log). When
// the host callback is unavailable it falls back to a JSON line on stderr.
// Logs never contain prompt text, tool schemas or credentials.
func logEvent(level, message string, fields map[string]any) {
	if hostReady.Load() {
		payload, err := json.Marshal(hostLogRequest{Level: level, Message: message, Fields: fields})
		if err == nil {
			var resp C.cliproxy_buffer
			ptr := C.CBytes(payload)
			rc := C.request_guard_host_call(hostLogMethod, (*C.uint8_t)(ptr), C.size_t(len(payload)), &resp)
			C.free(ptr)
			C.request_guard_host_free(resp.ptr, resp.len)
			if rc == 0 {
				return
			}
		}
	}
	entry := map[string]any{"time": time.Now().Format(time.RFC3339Nano), "level": level, "msg": message}
	for k, v := range fields {
		entry[k] = v
	}
	line, err := json.Marshal(entry)
	if err != nil {
		fmt.Fprintf(os.Stderr, "%s %s\n", level, message)
		return
	}
	fmt.Fprintln(os.Stderr, string(line))
}
