# Catalogue des technologies

Les profils et versions cibles viennent de [static/targets.json](../static/targets.json). Les transports viennent du [registre des pilotes](../equipment_drivers.py). Les données lues et leurs limites renvoient à la fiche de chaque pilote.

Les versions cibles servent de références de conception. La qualification sur équipement reste à documenter dans la [matrice de compatibilité](compatibilite.md). Pour les connecteurs en ligne de commande et les formats d’import, consulter la [collecte](collecte.md) et les [imports](../IMPORTS.md).

Profils recensés : 66.

Pour régénérer ce fichier depuis la racine du dépôt, exécuter `python -m tools.generate_technology_catalogue`.

## F5 — BIG-IP Local Traffic Manager

- Identifiant déclaré : `f5-bigip-ltm`
- Catégorie déclarée : `bigip`
- Versions déclarées : 17.0.x, 16.1.x, 15.1, 14.1, 13.1
- Transports du registre. API.
- API · `bigip` · VIP, pools, membres, Route Domains et routes statiques sur option. Automap et SNAT à plusieurs adresses restent indéterminés. [Périmètre](api-bigip.md)
- Diagnostic supplémentaire · [relevé des profils et échéances TLS par API](bigip-tls.md).
- Diagnostic supplémentaire · [échecs de négociation LTM par API ou syslog](f5-tls-events.md).

## F5 — BIG-IP Local Traffic Manager (historique)

- Identifiant déclaré : `f5-bigip-ltm-legacy`
- Catégorie déclarée : `bigip`
- Versions déclarées : 9.4.2 et ultérieures
- Collecte via le registre. Aucun pilote natif associé.

## Fortinet — FortiGate

- Identifiant déclaré : `fortinet-fortigate`
- Catégorie déclarée : `firewall`
- Versions déclarées : 7.6.x, 7.4.x, 7.2.x, 7.0.x, 6.4.x, 6.2, 6.0.x, 5.6.x
- Transports du registre. API, SSH.
- API · `fortigate` · politiques IPv4 et IPv6, objets et services du VDOM. Le NAT de politique est exclu. [Périmètre](api-fortigate.md)
- API · `fortiroutes` · routes actives IPv4 et IPv6. VRF 0. [Périmètre](api-fortiroutes.md)
- SSH · version, numéro de série, VDOM et sous-ensemble de la politique IPv4. Mode politique expérimental, limité aux objets prédéfinis `all` et `ALL`. [Périmètre](collecte-ssh.md)

## Fortinet — FortiManager

- Identifiant déclaré : `fortinet-fortimanager`
- Catégorie déclarée : `other`
- Versions déclarées : 7.6.x, 7.4.x, 7.2.x, 7.0.x, 6.4.x, 6.2.x, 6.0.x, 5.6.x, 5.4.x, 5.2.x, 5.0.x
- Transports du registre. API.
- API · `fortimanager` · politiques actives d’un FortiGate géré par proxy CMDB. Les paquets de politiques en préparation sont exclus. [Périmètre](api-fortimanager.md)

## Palo Alto Networks — PAN-OS

- Identifiant déclaré : `palo-alto-panos`
- Catégorie déclarée : `firewall`
- Versions déclarées : 12.1, 11.2.x, 11.1.x, 11.0.x, 10.2.x, 10.1.x, 10.0.x, 9.1.x, 9.0.x, 8.1.x
- Transports du registre. API.
- API · `panos` · règles Security IPv4 et IPv6 et objets du VSYS. Renseigner les zones. Les règles héritées sont exclues. [Périmètre](api-panos.md)
- API · `panroutes` · routes actives et liens inter-VSYS déclarés. Routeur virtuel classique. [Périmètre](api-panroutes.md)

## Palo Alto Networks — Panorama

- Identifiant déclaré : `palo-alto-panorama`
- Catégorie déclarée : `other`
- Versions déclarées : 12.1, 11.2.x, 11.1.x, 11.0.x, 10.2.x, 10.1.x, 10.0.x, 9.1.x, 9.0.x, 8.1.x
- Transports du registre. API.
- API · `panos` · règles Security IPv4 et IPv6 et objets du VSYS. Renseigner les zones. Les règles héritées sont exclues. [Périmètre](api-panos.md)
- API · `panroutes` · routes actives et liens inter-VSYS déclarés. Routeur virtuel classique. [Périmètre](api-panroutes.md)

## Palo Alto Networks — Prisma Access (managed by Panorama)

- Identifiant déclaré : `palo-alto-prisma-access`
- Catégorie déclarée : `firewall`
- Versions déclarées : Panorama up to 11.0.0, plugin cloud_services-6.1.0-h2
- Collecte via le registre. Aucun pilote natif associé.

## Palo Alto Networks — Strata Cloud Manager (SCM)

- Identifiant déclaré : `palo-alto-strata-cloud-manager`
- Catégorie déclarée : `other`
- Versions déclarées : 2026_Rx, 2025_Rx
- Collecte via le registre. Aucun pilote natif associé.

## Stormshield — SNS

- Identifiant déclaré : `stormshield-sns`
- Catégorie déclarée : `firewall`
- Versions déclarées : 4.x, 5.x
- Transports du registre. API.
- API · `stormshield` · filtrage local actif. Renseigner les correspondances d’objets. [Périmètre](api-stormshield.md)
- API · `snsroutes` · routes statiques IPv4 et IPv6 configurées. La table dynamique est exclue. [Périmètre](api-snsroutes.md)

## Akamai — Guardicore

- Identifiant déclaré : `akamai-guardicore`
- Catégorie déclarée : `other`
- Versions déclarées : Inconnue (non précisée dans la source)
- Collecte via le registre. Aucun pilote natif associé.

## Amazon — AWS

- Identifiant déclaré : `amazon-aws`
- Catégorie déclarée : `gateway`
- Versions déclarées : Inconnue (non précisée dans la source)
- Collecte via le registre. Aucun pilote natif associé.

## Amazon — AWS EC2

- Identifiant déclaré : `amazon-aws-ec2`
- Catégorie déclarée : `other`
- Versions déclarées : Inconnue (non précisée dans la source)
- Collecte via le registre. Aucun pilote natif associé.

## Arista — CVP

- Identifiant déclaré : `arista-cvp`
- Catégorie déclarée : `other`
- Versions déclarées : Inconnue (non précisée dans la source)
- Collecte via le registre. Aucun pilote natif associé.

## Arista — CloudVision as a Service and on-prem CloudVision

- Identifiant déclaré : `arista-cloudvision`
- Catégorie déclarée : `other`
- Versions déclarées : Inconnue (non précisée dans la source)
- Collecte via le registre. Aucun pilote natif associé.

## Arista — EOS

- Identifiant déclaré : `arista-eos`
- Catégorie déclarée : `switch_l3`
- Versions déclarées : 4.35.0F, 4.29.4M
- Collecte via le registre. Aucun pilote natif associé.

## Aruba — CX Switches

- Identifiant déclaré : `aruba-cx-switches`
- Catégorie déclarée : `switch_l3`
- Versions déclarées : AOS-CX 10.13, AOS-CX 10.14, AOS-CX 10.15
- Collecte via le registre. Aucun pilote natif associé.

## Aruba — CX10000

- Identifiant déclaré : `aruba-cx10000`
- Catégorie déclarée : `switch_l3`
- Versions déclarées : Inconnue (non précisée dans la source)
- Collecte via le registre. Aucun pilote natif associé.

## Aruba — EdgeConnect (formerly Silver Peak) Orchestrator

- Identifiant déclaré : `aruba-edge-connect-orchestrator`
- Catégorie déclarée : `other`
- Versions déclarées : 9.6.x, 9.5.x, 9.4.x, 9.3.x
- Collecte via le registre. Aucun pilote natif associé.

## Aruba — Networking Fabric Composer (AFC)

- Identifiant déclaré : `aruba-afc`
- Catégorie déclarée : `other`
- Versions déclarées : AFC v.X, AFC 7.0.X
- Collecte via le registre. Aucun pilote natif associé.

## Check Point — CloudGuard integrations (Azure, Amazon AWS, Cisco ACI, VMware NSX)

- Identifiant déclaré : `checkpoint-cloudguard-integrations`
- Catégorie déclarée : `gateway`
- Versions déclarées : Inconnue (non précisée dans la source)
- Collecte via le registre. Aucun pilote natif associé.

## Check Point — Domains (CMA and SmartCenter)

- Identifiant déclaré : `checkpoint-domains-cma-smartcenter`
- Catégorie déclarée : `other`
- Versions déclarées : R82 (Check Point API 1.8), R81.20, R81.10 (API 1.8), R81 GA (API 1.7), R81 (API 1.7), R80.40 (API 1.5 and 1.6), R80.30 (API 1.4 and 1.5), R80.20 (API 1.1 and 1.4), R80.10 Jumbo Hotfix T70 et ultérieures, R80
- Collecte via le registre. Aucun pilote natif associé.

## Check Point — Edge devices

- Identifiant déclaré : `checkpoint-edge-devices`
- Catégorie déclarée : `firewall`
- Versions déclarées : Inconnue (non précisée dans la source)
- Collecte via le registre. Aucun pilote natif associé.

## Check Point — Gateways

- Identifiant déclaré : `checkpoint-gateways`
- Catégorie déclarée : `firewall`
- Versions déclarées : R82 (Check Point API 1.8), R81.20, R81.10 (API 1.8), R81 GA (API 1.7), R81 (API 1.7), R80.40 (API 1.5 and 1.6), R80.30 (API 1.4 and 1.5), R80.20 (API 1.1 and 1.4), R80.10 Jumbo Hotfix T70 et ultérieures, R80
- Collecte via le registre. Aucun pilote natif associé.

## Check Point — Maestro

- Identifiant déclaré : `checkpoint-maestro`
- Catégorie déclarée : `other`
- Versions déclarées : R82.20
- Collecte via le registre. Aucun pilote natif associé.

## Check Point — Multi-domain Security Management (MDS, Provider-1)

- Identifiant déclaré : `checkpoint-mds-provider1`
- Catégorie déclarée : `other`
- Versions déclarées : R82 (Check Point API 1.8), R81.20, R81.10 (API 1.8), R81 GA (API 1.7), R81 (API 1.7), R80.40 (API 1.5 and 1.6), R80.30 (API 1.4 and 1.5), R80.20 (API 1.1 and 1.4), R80.10 Jumbo Hotfix T70 et ultérieures, R80
- Collecte via le registre. Aucun pilote natif associé.

## Check Point — Smart-1 Cloud

- Identifiant déclaré : `checkpoint-smart1-cloud`
- Catégorie déclarée : `other`
- Versions déclarées : Inconnue (non précisée dans la source)
- Collecte via le registre. Aucun pilote natif associé.

## Check Point — VPN-1 VSX Virtual Edition (VE) Edge

- Identifiant déclaré : `checkpoint-vpn1-vsx-ve-edge`
- Catégorie déclarée : `firewall`
- Versions déclarées : Inconnue (non précisée dans la source)
- Collecte via le registre. Aucun pilote natif associé.

## Check Point — VSX

- Identifiant déclaré : `checkpoint-vsx`
- Catégorie déclarée : `firewall`
- Versions déclarées : Inconnue (non précisée dans la source)
- Collecte via le registre. Aucun pilote natif associé.

## Cisco — ASA

- Identifiant déclaré : `cisco-asa`
- Catégorie déclarée : `firewall`
- Versions déclarées : 9.18, 9.13, 9.2-9.9, 9.1
- Collecte via le registre. Aucun pilote natif associé.

## Cisco — ASR9000/CRS

- Identifiant déclaré : `cisco-asr9000-crs`
- Catégorie déclarée : `router`
- Versions déclarées : 7.5.1
- Collecte via le registre. Aucun pilote natif associé.

## Cisco — Application Centric Infrastructure (ACI) - APIC

- Identifiant déclaré : `cisco-aci-apic`
- Catégorie déclarée : `other`
- Versions déclarées : 6.1, 6.0, 5.2, 5.1, 4.2, 4.0
- Collecte via le registre. Aucun pilote natif associé.

## Cisco — FWSM

- Identifiant déclaré : `cisco-fwsm`
- Catégorie déclarée : `firewall`
- Versions déclarées : 5 (including Virtual Contexts), 4
- Collecte via le registre. Aucun pilote natif associé.

## Cisco — Firewall Management Center (FMC, formerly Firepower)

- Identifiant déclaré : `cisco-fmc`
- Catégorie déclarée : `other`
- Versions déclarées : 7.7, 7.6.x, 7.5.x, 7.4.x, 7.3.x, 7.2.x, 7.0.x, 6.3-6.7
- Collecte via le registre. Aucun pilote natif associé.

## Cisco — Firewall Threat Defense (via FMC)

- Identifiant déclaré : `cisco-firepower-threat-defense`
- Catégorie déclarée : `firewall`
- Versions déclarées : Inconnue (non précisée dans la source)
- Collecte via le registre. Aucun pilote natif associé.

## Cisco — IOS XE

- Identifiant déclaré : `cisco-ios-xe`
- Catégorie déclarée : `router`
- Versions déclarées : 17.16.x, 17.6, 17.3
- Transports du registre. API.
- API · `ios` · une ACL IPv4 étendue nommée. Documenter séparément l’association aux interfaces. [Périmètre](api-ios.md)

## Cisco — IOS XR

- Identifiant déclaré : `cisco-ios-xr`
- Catégorie déclarée : `router`
- Versions déclarées : 25.2.X, 7.5.x
- Collecte via le registre. Aucun pilote natif associé.

## Cisco — IOS-XE SD-WAN (Viptela cEdge)

- Identifiant déclaré : `cisco-ios-xe-sdwan-viptela-cedge`
- Catégorie déclarée : `router`
- Versions déclarées : 17.03.04, 16.12.05
- Collecte via le registre. Aucun pilote natif associé.

## Cisco — Nexus 1000V

- Identifiant déclaré : `cisco-nexus-1000v`
- Catégorie déclarée : `switch_l3`
- Versions déclarées : 4.2, 5.1
- Collecte via le registre. Aucun pilote natif associé.

## Cisco — Nexus switches

- Identifiant déclaré : `cisco-nexus-switches`
- Catégorie déclarée : `switch_l3`
- Versions déclarées : 10.3x, 6.2.1, 7.0, 8.1
- Collecte via le registre. Aucun pilote natif associé.

## Cisco — Switches and routers - IOS

- Identifiant déclaré : `cisco-switches-routers-ios`
- Catégorie déclarée : `router`
- Versions déclarées : 12.1, 12.2(44)se5, 15.1(4)m2
- Collecte via le registre. Aucun pilote natif associé.

## Cisco Meraki — Dashboard API

- Identifiant déclaré : `meraki-dashboard`
- Catégorie déclarée : `other`
- Versions déclarées : 1.28.0
- Collecte via le registre. Aucun pilote natif associé.

## Cisco Meraki — MX Firewall

- Identifiant déclaré : `meraki-mx`
- Catégorie déclarée : `firewall`
- Versions déclarées : Inconnue (non précisée dans la source)
- Collecte via le registre. Aucun pilote natif associé.

## Cisco Meraki — Z-series Teleworker Gateway Firewall

- Identifiant déclaré : `meraki-z-series`
- Catégorie déclarée : `firewall`
- Versions déclarées : Inconnue (non précisée dans la source)
- Collecte via le registre. Aucun pilote natif associé.

## Forcepoint — SMC

- Identifiant déclaré : `forcepoint-smc`
- Catégorie déclarée : `other`
- Versions déclarées : 7.4, 7.3, 7.2, 7.1.1, 7.1, 7.0, 6.10, 6.9, 6.8, 6.7, 6.5, 6.4, 6.3, 6.1, 5.10, 5.6–5.9
- Collecte via le registre. Aucun pilote natif associé.

## Forcepoint — Sidewinder (formerly Firewall Enterprise)

- Identifiant déclaré : `forcepoint-sidewinder`
- Catégorie déclarée : `firewall`
- Versions déclarées : 8.3
- Collecte via le registre. Aucun pilote natif associé.

## Google Cloud — Standalone GCP VPC

- Identifiant déclaré : `google-cloud-standalone-vpc`
- Catégorie déclarée : `other`
- Versions déclarées : Inconnue (non précisée dans la source)
- Collecte via le registre. Aucun pilote natif associé.

## Google Cloud — Standalone GCP project

- Identifiant déclaré : `google-cloud-standalone-project`
- Catégorie déclarée : `other`
- Versions déclarées : Inconnue (non précisée dans la source)
- Collecte via le registre. Aucun pilote natif associé.

## Huawei — Firewall (USG and Eudemon Series)

- Identifiant déclaré : `huawei-firewall`
- Catégorie déclarée : `firewall`
- Versions déclarées : V600R023C10
- Collecte via le registre. Aucun pilote natif associé.

## Huawei — Router (CloudEngine CE, NetEngine NE, S-Series)

- Identifiant déclaré : `huawei-router`
- Catégorie déclarée : `router`
- Versions déclarées : V600R024C10
- Collecte via le registre. Aucun pilote natif associé.

## Illumio — Segmentation

- Identifiant déclaré : `illumio-segmentation`
- Catégorie déclarée : `other`
- Versions déclarées : 25.x
- Collecte via le registre. Aucun pilote natif associé.

## Juniper — M/MX

- Identifiant déclaré : `juniper-m-mx`
- Catégorie déclarée : `router`
- Versions déclarées : 19.4 R3-S1.3, 16.1 R4, 13.3 R10.2, 12.3
- Collecte via le registre. Aucun pilote natif associé.

## Juniper — NetScreen ISG

- Identifiant déclaré : `juniper-netscreen-isg`
- Catégorie déclarée : `firewall`
- Versions déclarées : 6.3
- Collecte via le registre. Aucun pilote natif associé.

## Juniper — NetScreen SSG

- Identifiant déclaré : `juniper-netscreen-ssg`
- Catégorie déclarée : `firewall`
- Versions déclarées : 6.3
- Collecte via le registre. Aucun pilote natif associé.

## Juniper — SRX

- Identifiant déclaré : `juniper-srx`
- Catégorie déclarée : `firewall`
- Versions déclarées : 22-1R1, 21.2R3, 20.4R3, 19.4, 15.1, 12.3x48, 12.1, 10.4
- Collecte via le registre. Aucun pilote natif associé.

## Microsoft Azure — Azure Firewall Premium

- Identifiant déclaré : `microsoft-azure-firewall-premium`
- Catégorie déclarée : `firewall`
- Versions déclarées : Inconnue (non précisée dans la source)
- Collecte via le registre. Aucun pilote natif associé.

## Microsoft Azure — Azure Firewall Standard

- Identifiant déclaré : `microsoft-azure-firewall-standard`
- Catégorie déclarée : `firewall`
- Versions déclarées : Inconnue (non précisée dans la source)
- Collecte via le registre. Aucun pilote natif associé.

## Microsoft Azure — Azure Resource Manager

- Identifiant déclaré : `microsoft-azure-resource-manager`
- Catégorie déclarée : `other`
- Versions déclarées : Inconnue (non précisée dans la source)
- Collecte via le registre. Aucun pilote natif associé.

## Pensando — Policy and Service Manager (PSM)

- Identifiant déclaré : `pensando-psm`
- Catégorie déclarée : `other`
- Versions déclarées : PSM, PSM 1.80.8-T4
- Collecte via le registre. Aucun pilote natif associé.

## Symantec (formerly Blue Coat) — Proxy AV/SG

- Identifiant déclaré : `symantec-proxy-av-sg`
- Catégorie déclarée : `other`
- Versions déclarées : 400
- Collecte via le registre. Aucun pilote natif associé.

## Symantec (formerly Blue Coat) — SGOS

- Identifiant déclaré : `symantec-sgos`
- Catégorie déclarée : `other`
- Versions déclarées : 5.3.2.1, 6.7.1.1
- Collecte via le registre. Aucun pilote natif associé.

## VMware — NSX AVS

- Identifiant déclaré : `vmware-nsx-avs`
- Catégorie déclarée : `other`
- Versions déclarées : 4.11
- Collecte via le registre. Aucun pilote natif associé.

## VMware — NSX on-premises, VMC, GCVE

- Identifiant déclaré : `vmware-nsx-onprem-vmc-gcve`
- Catégorie déclarée : `other`
- Versions déclarées : 9.1, 4.2, 4.1, 4.0, 3.2.x, 3.1, 3.0
- Collecte via le registre. Aucun pilote natif associé.

## VMware — vCenter

- Identifiant déclaré : `vmware-vcenter`
- Catégorie déclarée : `other`
- Versions déclarées : 9.1, 8.0, 7.0, 6.5
- Collecte via le registre. Aucun pilote natif associé.

## VeloCloud — Orchestrator

- Identifiant déclaré : `velocloud-orchestrator`
- Catégorie déclarée : `other`
- Versions déclarées : 25.x
- Collecte via le registre. Aucun pilote natif associé.

## Versa Networks — SD-WAN Director

- Identifiant déclaré : `versa-sdwan-director`
- Catégorie déclarée : `other`
- Versions déclarées : 22.1.X
- Collecte via le registre. Aucun pilote natif associé.

## Zscaler — Internet Access (ZIA) cloud firewall

- Identifiant déclaré : `zscaler-zia`
- Catégorie déclarée : `firewall`
- Versions déclarées : Inconnue (non précisée dans la source)
- Collecte via le registre. Aucun pilote natif associé.
