# SPDX-License-Identifier: GPL-3.0-only
# Télémétrie facultative, pour un serveur virtuel TCP de recette sans OneConnect.
# Aucun changement de profil, certificat, code de vérification ou trafic.

when CLIENT_ACCEPTED {
    # Le contexte client fournit l'adresse et le port réellement visés.
    set cf_client_ip [IP::client_addr]
    set cf_client_port [TCP::client_port]
    set cf_vip_ip [IP::local_addr]
    set cf_vip_port [TCP::local_port]
}

when SERVER_CONNECTED {
    if {![info exists cf_client_ip]} {
        return
    }

    # L'adresse et le port locaux côté serveur correspondent à la source
    # réellement utilisée, avec ou sans SNAT.
    set cf_snat_ip [serverside {IP::local_addr}]
    set cf_snat_port [serverside {TCP::local_port}]
    set cf_member_ip [IP::server_addr]
    set cf_member_port [serverside {TCP::remote_port}]
    log local0. "CF_TLS1 [clock seconds] bind $cf_client_ip $cf_client_port $cf_vip_ip $cf_vip_port $cf_snat_ip $cf_snat_port $cf_member_ip $cf_member_port 0"
}

when CLIENTSSL_CLIENTCERT {
    if {![info exists cf_client_ip] || [SSL::cert count] == 0} {
        return
    }
    set cf_verify_code [SSL::verify_result]
    if {$cf_verify_code != 0} {
        log local0. "CF_TLS1 [clock seconds] verify_client $cf_client_ip $cf_client_port $cf_vip_ip $cf_vip_port - 0 - 0 $cf_verify_code"
    }
}

when SERVERSSL_SERVERCERT {
    if {![info exists cf_client_ip] || ![info exists cf_member_ip]} {
        return
    }
    set cf_verify_code [SSL::verify_result]
    if {$cf_verify_code != 0} {
        log local0. "CF_TLS1 [clock seconds] verify_server $cf_client_ip $cf_client_port $cf_vip_ip $cf_vip_port $cf_snat_ip $cf_snat_port $cf_member_ip $cf_member_port $cf_verify_code"
    }
}
