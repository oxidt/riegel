#import "protocol.h"
#include <pwd.h>
#include <unistd.h>

struct Grant;
extern void riegel_broker_expire(struct Grant **slot, bool disconnect);
extern int riegel_broker_request(struct Grant **slot, const char *home, const char *operation,
                                 uint8_t *out, size_t capacity);

static void accept_peer(xpc_connection_t peer) {
    if (xpc_connection_set_peer_code_signing_requirement(peer, RIEGEL_PEER("com.oxidt.riegel"))) {
        xpc_connection_cancel(peer);
        return;
    }
    // Serialize approvals on the main thread for the YubiKey window.
    xpc_connection_set_target_queue(peer, dispatch_get_main_queue());
    // The slot belongs to this verified peer alone. A new connection starts empty.
    __block struct Grant *grant = NULL;
    __block dispatch_source_t timer = NULL;
    xpc_connection_set_event_handler(peer, ^(xpc_object_t message) {
        if (xpc_get_type(message) != XPC_TYPE_DICTIONARY) {
            if (timer) dispatch_source_cancel(timer);
            timer = NULL;
            riegel_broker_expire(&grant, true);
            return;
        }
        xpc_object_t reply = xpc_dictionary_create_reply(message);
        if (!reply) return;
        const char *operation = xpc_dictionary_get_string(message, "request");
        int status = 125;
        uint8_t output[65536] = {0};
        if (xpc_dictionary_get_count(message) == 1 && operation &&
            xpc_string_get_length(xpc_dictionary_get_value(message, "request")) <= 512 &&
            strlen(operation) == xpc_string_get_length(xpc_dictionary_get_value(message, "request"))) {
            struct passwd *user = getpwuid(getuid());
            if (user && user->pw_dir) {
                status = riegel_broker_request(&grant, user->pw_dir, operation, output, sizeof(output));
            }
        }
        if (grant && !timer) {
            timer = dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER, 0, 0, dispatch_get_main_queue());
            dispatch_source_set_timer(timer, dispatch_time(DISPATCH_TIME_NOW, NSEC_PER_SEC), NSEC_PER_SEC, 0);
            dispatch_source_set_event_handler(timer, ^{
                riegel_broker_expire(&grant, false);
                if (!grant && timer) {
                    dispatch_source_cancel(timer);
                    timer = NULL;
                }
            });
            dispatch_activate(timer);
        }
        xpc_dictionary_set_int64(reply, "status", status);
        if (status == 0) xpc_dictionary_set_string(reply, "output", (const char *)output);
        xpc_connection_send_message(xpc_dictionary_get_remote_connection(message), reply);
    });
    xpc_connection_activate(peer);
}

int main(void) {
    xpc_main(accept_peer);
}
