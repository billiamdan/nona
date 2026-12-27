/* SPDX-License-Identifier: MIT OR Apache-2.0 */

/*
 * A program that only contains what a node needs of the core, so that the linker shows how large
 * that is. It is not made to run. README.md says how it is used.
 */

#include <stdio.h>
#ifdef WITH_WIFI
#include <esp_event.h>
#include <esp_netif.h>
#include <esp_wifi.h>
#include <lwip/sockets.h>
#include <nvs_flash.h>
#endif

#include "nona/block.h"
#include "nona/credential.h"
#include "nona/handshake.h"
#include "nona/node.h"
#include "nona/peer.h"

/* The two operations of ML-KEM-768 that the node needs, because it begins every handshake. */
int ml_kem_768_stack_keypair_derand(uint8_t *public_key, uint8_t *private_key,
                                    const uint8_t *random);
int ml_kem_768_stack_dec(uint8_t *secret, const uint8_t *ciphertext, const uint8_t *private_key);

typedef void (*function)(void);

/* Whatever the program of a node calls. What a Head calls is not in here. */
static const function NEEDED[] = {
    (function)printf, /* so that the list is never empty */
#ifdef WITH_NONA
    /* A session: the handshake, the conversation after it, and large bodies in blocks. */
    (function)nona_crypto_start,
    (function)nona_node_handshake_start,
    (function)nona_node_handshake_stop,
    (function)nona_node_handshake_set_address,
    (function)nona_node_handshake_asked,
    (function)nona_node_handshake_may_ask,
    (function)nona_node_handshake_begin,
    (function)nona_node_handshake_receive,
    (function)nona_node_handshake_stored,
    (function)nona_node_handshake_poll,
    (function)nona_handshake_is_wish,
    (function)nona_session_parameters,
    (function)nona_peer_start,
    (function)nona_peer_stop,
    (function)nona_peer_set_address,
    (function)nona_peer_came_from,
    (function)nona_peer_replace_key,
    (function)nona_peer_stored,
    (function)nona_peer_get_health,
    (function)nona_peer_ask,
    (function)nona_peer_give_up,
    (function)nona_peer_answer,
    (function)nona_peer_tell,
    (function)nona_peer_forget,
    (function)nona_peer_is_for,
    (function)nona_peer_receive,
    (function)nona_peer_poll,
    (function)nona_block_read,
    (function)nona_block_write,
    (function)nona_block_after,
    (function)nona_block_answer,
    (function)nona_block_cut,
    (function)nona_body_begin,
    (function)nona_body_put,
    /* The credentials of its Heads, and its own name. */
    (function)nona_crypto_public_key_of,
    (function)nona_id_of_key,
    (function)nona_id_is,
    (function)nona_root_read,
    (function)nona_credential_check_head,
    (function)nona_session_credential,
    /* What it offers. */
    (function)nona_node_start,
    (function)nona_node_serve,
    (function)nona_node_happened,
    (function)nona_node_poll,
    (function)nona_node_report,
    (function)nona_node_report_at,
    (function)nona_node_unfollow,
#endif
#ifdef WITH_ML_KEM
    (function)ml_kem_768_stack_keypair_derand,
    (function)ml_kem_768_stack_dec,
#endif
};

#ifdef WITH_WIFI
/* What a node on Wi-Fi calls anyway: it joins a network and sends datagrams. */
static void use_the_network(void)
{
    const wifi_init_config_t usual = WIFI_INIT_CONFIG_DEFAULT();
    wifi_config_t network = {.sta = {.ssid = "a network", .password = "its password"}};
    struct sockaddr_in to = {.sin_family = AF_INET};
    char byte = 0;
    nvs_flash_init();
    esp_netif_init();
    esp_event_loop_create_default();
    esp_netif_create_default_wifi_sta();
    esp_wifi_init(&usual);
    esp_wifi_set_mode(WIFI_MODE_STA);
    esp_wifi_set_config(WIFI_IF_STA, &network);
    esp_wifi_start();
    esp_wifi_connect();
    const int udp = socket(AF_INET, SOCK_DGRAM, 0);
    sendto(udp, &byte, 1, 0, (struct sockaddr *)&to, sizeof to);
    recvfrom(udp, &byte, 1, 0, NULL, NULL);
}
#endif

void app_main(void)
{
#ifdef WITH_WIFI
    use_the_network();
#endif
    for (size_t i = 0; i < sizeof NEEDED / sizeof NEEDED[0]; i++) {
        printf("%p\n", (void *)NEEDED[i]);
    }
}
