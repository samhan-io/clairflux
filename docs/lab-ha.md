# Laboratoire HA sur KVM/libvirt

Le générateur prépare une paire d’appliances sur KVM et deux invités Linux de test. Chaque constructeur est testé séparément. La génération n’accède ni aux images de base ni à l’hyperviseur. Les plans n’ont pas été démarrés avec des images constructeur. Ce laboratoire mesure le comportement des appareils de recette. Il n’atteste pas que ClairFlux simule leur état de session ou leur basculement.

## Préparer les images

Utiliser un hôte KVM x86-64 dédié, avec libvirt, QEMU, assez de ressources pour les quatre machines et les outils `virt-xml-validate`, `qemu-img` et `tcpdump`. Employer deux licences compatibles pour la paire et le même firmware sur les deux membres. Fournir l’image QCOW2 de déploiement KVM du constructeur, obtenue sous licence, et une image Linux QCOW2 amorçable en mode BIOS avec compte console, `ip` et `iperf3` déjà installés. Contrôler leur provenance et leurs empreintes. Si une activation exige un accès externe, préparer l’activation selon la procédure autorisée de l’éditeur avant la recette isolée. Les modèles et versions ci-dessous sont des références de configuration.

| Profil | Vérifier avant le déploiement |
| --- | --- |
| `fortigate` | FortiGate-VM et guide KVM 7.6.0. Disque VirtIO et ressources conformes à la licence. Configurer FGCP actif/passif, interfaces de battement sur HA1 et HA2 et option de reprise de session pour le scénario qui la mesure. [Fortinet, déploiement KVM 7.6.0](https://docs.fortinet.com/document/fortigate-private-cloud/7.6.0/kvm-administration-guide/659352/deploying-the-fortigate-vm) · [FortiOS 7.6.0, configuration HA](https://docs.fortinet.com/document/fortigate/7.6.0/cli-reference/857448677/config-system-ha). |
| `panos` | VM-Series pour KVM, par exemple la référence PAN-OS 11.1.4/hyperviseur de la matrice. Confirmer les ressources et l’éligibilité de la licence. Configurer HA actif/passif, HA1 pour le contrôle et HA2 pour la synchronisation, avec les mêmes ressources sur les deux pairs. [Palo Alto Networks, matrice VM-Series](https://docs.paloaltonetworks.com/compatibility-matrix/reference/vm-series-firewalls/vms-series-hypervisor-support) · [Déploiements VM-Series](https://docs.paloaltonetworks.com/vm-series/getting-started/about-the-vm-series-firewall) · [Configuration HA actif/passif](https://docs.paloaltonetworks.com/ngfw/administration/high-availability/set-up-activepassive-ha/configure-activepassive-ha). |
| `bigip` | BIG-IP VE, par exemple la branche 17.1.x sur Linux KVM selon la matrice F5. Configurer Device Service Clustering, groupe Sync-Failover, adresses de synchronisation et de mirroring, VIP côté client et adresse flottante côté serveur si utilisée. Valider le mirroring sur le serveur virtuel de test. Vérifier les notes SMBIOS et QEMU de la procédure KVM. [F5, matrice BIG-IP VE](https://clouddocs.f5.com/cloud/public/v1/matrix.html#linux-kvm-xen-project-and-openstack) · [Déploiement VE sur KVM](https://clouddocs.f5.com/cloud/public/v1/kvm/kvm_setup.html) · [Administration Device Service Clustering](https://techdocs.f5.com/content/kb/en-us/products/big-ip_ltm/manuals/product/bigip-system-device-service-clustering-administration-13-0-0/_jcr_content/pdfAttach/download/file.res/BIG-IP_Device_Service_Clustering__Administration.pdf#page=97). |
| `sns` | SNS EVA pour KVM, par exemple la branche SNS 4.8 LTSB avec un modèle EVA et une version Linux compatibles. Configurer les liens de synchronisation HA sur les réseaux dédiés selon le guide de la version utilisée. [Stormshield, matrice des firewalls virtuels](https://documentation.stormshield.eu/PLC/SNS/en/Content/SNS_Product_Life_Cycle/Matrices_virtual_firewalls.htm) · [Guide de déploiement EVA](https://documentation.stormshield.eu/SNS/v4/en/Content/PDF/InstallationGuides/sns-en_EVA_Installation-Guide.pdf) · [Recommandations HA SNS](https://documentation.stormshield.eu/SNS/v5/en/Content/High_Availability/Recommendations.htm). |

Références consultées le 30 décembre 2026. Vérifier également le contrôleur disque, le modèle de carte et le type de machine selon la matrice de la version retenue. Le plan propose PC/i440fx et des périphériques VirtIO. Les noms d’interfaces côté constructeur sont à confirmer par les adresses MAC du plan. Si le produit exige un disque ou un périphérique supplémentaire, adapter et valider sa définition avant import.

## Générer et vérifier hors ligne

Depuis la racine du dépôt, remplacer les chemins et les ressources par ceux de la paire licenciée. Créer le répertoire parent `/var/lib/libvirt/images` selon les règles de l’hôte si nécessaire. `--out` doit désigner un sous-répertoire neuf. Les lectures et écritures de l’hyperviseur ne font pas partie de cette commande.

    python -m lab.appliances --id recette1 --vendor fortigate \
      --appliance-image /srv/images/fortios.qcow2 \
      --linux-image /srv/images/linux-recette.qcow2 \
      --vcpus 4 --memory-mib 8192 --out /var/lib/libvirt/images/cf-recette1

    cd /var/lib/libvirt/images/cf-recette1
    for role in a b client serveur; do virt-xml-validate "$role.xml" domain || exit; done
    for seg in mgmt left right ha1 ha2; do virt-xml-validate "net-$seg.xml" network || exit; done

Examiner `plan.json`. Les ponts n’ont ni adresse hôte, ni DHCP, ni DNS, ni transfert sur un réseau externe. Leur séparation dépend aussi de la configuration de l’hôte et des invités. Vérifier leur absence avant l’import avec `ip link show` et `virsh -c qemu:///system net-list --all`. La console graphique des VM écoute uniquement sur la boucle locale. Pour joindre les API de recette, utiliser temporairement un invité d’administration autorisé relié au seul segment `mgmt`. Désactiver tout routage dans cet invité. [libvirt, format des réseaux](https://libvirt.org/formatnetwork.html).

## Adresser et préparer le scénario

| Segment | Affectation proposée |
| --- | --- |
| `mgmt` | Membres A et B en `192.0.2.11/24` et `192.0.2.12/24`. Invité d’administration éventuel en `192.0.2.20/24`. Aucune passerelle. |
| `left` | Client Linux en `198.18.11.10/24`. Passerelle ou VIP côté client en `198.18.11.1`. |
| `right` | Serveur Linux en `198.18.12.10/24`. Passerelle ou adresse flottante côté serveur en `198.18.12.1`. |
| `ha1` | Premier lien HA entre A et B. Adresses `198.18.13.1/30` et `198.18.13.2/30` si le mécanisme utilise IP. |
| `ha2` | Second lien HA entre A et B. Adresses `198.18.14.1/30` et `198.18.14.2/30` si le mécanisme utilise IP. |

Avant le démarrage, créer un disque de travail QCOW2 distinct pour chaque VM à partir des chemins `base` et `disk` du plan. Répéter la commande pour A, B, client et serveur. Utiliser uniquement des images de base QCOW2 locales vérifiées et autonomes. Vérifier que le fichier de destination n’existe pas.

    test ! -e a.qcow2 && qemu-img create -f qcow2 -F qcow2 -b /srv/images/fortios.qcow2 a.qcow2
    qemu-img info --output=json a.qcow2

Sur l’hôte de recette autorisé, vérifier que les noms d’invités et de réseaux du plan sont libres. Définir les réseaux avec `virsh -c qemu:///system net-define net-left.xml` et les démarrer avec `net-start NOM_DU_PLAN`. Répéter pour chacun des cinq segments. Après création des quatre disques, définir chaque invité avec `virsh -c qemu:///system define a.xml`. Démarrer les invités du plan manuellement avec `virsh -c qemu:///system start NOM_DU_PLAN`, sans activer le démarrage automatique, puis vérifier les journaux libvirt et la console. Configurer la paire via les procédures constructeur, ainsi qu’une seule autorisation TCP/5201 du client vers le serveur. Pour BIG-IP, publier le serveur de test via le VIP. Pour les pare-feu, commencer sans NAT puis répéter avec les traductions explicites du scénario.

## Vérifier et consigner le basculement

1. Vérifier l’état actif/passif, les liens HA et la synchronisation de la configuration. Confirmer l’absence de route vers un réseau extérieur. Relever les versions, les paramètres HA et l’état initial de chaque pair.
2. Lancer `iperf3 -s -B 198.18.12.10` sur le serveur. Depuis le client, lancer `iperf3 -c 198.18.12.10 -B 198.18.11.10 -t 90 -i 1`. Pour BIG-IP, remplacer la cible par `198.18.11.1`, le VIP publié. Vérifier que le flux passe avant l’événement. Les invités reçoivent uniquement des routes pour les segments de ce scénario, via les passerelles de la table lorsque nécessaires.
3. Capturer sur les ponts `left` et `right`, dans des fichiers distincts. Pour chaque pont relevé dans `plan.json`, utiliser `tcpdump -i PONT_DU_PLAN -nn -s 0 -w segment.pcap 'arp or tcp port 5201'`. Noter l’heure UTC et protéger les traces. Consulter séparément les journaux HA de chaque appliance.
4. Pendant le flux, déclencher un transfert actif/passif documenté par le constructeur sur cette paire dédiée. Corréler le changement d’état, les paquets observés et toute interruption. Vérifier la continuité de la connexion TCP à l’aide du quadruplet et des numéros de séquence. Un nouveau SYN indique une nouvelle connexion. Faire ensuite un essai indépendant pour mesurer la reprise des nouvelles connexions. Répéter avec et sans synchronisation d’état lorsqu’elle est configurable et prise en charge.
5. Prélever les routes et politiques via les API de lecture avec les profils ClairFlux existants. Comparer les révisions d’avant et d’après au parcours observé, en relevant les ambiguïtés et les éléments manquants. Conserver un relevé anonymisé de la topologie, des versions, des dates, de la mesure de coupure et des écarts. Les captures peuvent contenir des données sensibles. Réserver leur diffusion aux personnes autorisées.

Pour arrêter la recette, éteindre les invités du plan et arrêter ses seuls réseaux après confirmation que leurs ponts n’hébergent plus de VM. Conserver les preuves séparément des disques de travail. Ne pas supprimer les images de base. Si les deux pairs tournent sur un seul hôte, l’essai couvre le transfert entre invités et ne couvre pas la panne complète de l’hyperviseur.

Validation hors ligne du générateur avec `python -m unittest -v test_appliances`.
