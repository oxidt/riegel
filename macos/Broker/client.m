#import "protocol.h"

// Only a successful reply contains a string. A missing or untrusted service
// must never cause a retry or a local unlock.
void *riegel_connect(void) {
    @autoreleasepool {
        xpc_connection_t peer = xpc_connection_create(BROKER_ID, NULL);
        if (!peer || xpc_connection_set_peer_code_signing_requirement(peer, RIEGEL_PEER(BROKER_ID))) {
            return NULL;
        }
        xpc_connection_set_event_handler(peer, ^(xpc_object_t event) { (void)event; });
        xpc_connection_activate(peer);
        return (__bridge_retained void *)peer;
    }
}

void riegel_disconnect(void *handle) {
    xpc_connection_t peer = (__bridge_transfer xpc_connection_t)handle;
    xpc_connection_cancel(peer);
}

int riegel_request(void *handle, const char *operation, uint8_t *out, size_t capacity) {
    @autoreleasepool {
        xpc_connection_t peer = (__bridge xpc_connection_t)handle;
        xpc_object_t message = xpc_dictionary_create_empty();
        xpc_dictionary_set_string(message, "request", operation);
        xpc_object_t reply = xpc_connection_send_message_with_reply_sync(peer, message);
        if (xpc_get_type(reply) != XPC_TYPE_DICTIONARY) return -1;
        xpc_object_t status = xpc_dictionary_get_value(reply, "status");
        if (!status || xpc_get_type(status) != XPC_TYPE_INT64) return -1;
        int64_t code = xpc_dictionary_get_int64(reply, "status");
        if (code != 0) return code == 1 || code == 125 || code == 126 ? (int)code : -1;
        const char *output = xpc_dictionary_get_string(reply, "output");
        if (!output || strlcpy((char *)out, output, capacity) >= capacity) return -1;
        return 0;
    }
}
