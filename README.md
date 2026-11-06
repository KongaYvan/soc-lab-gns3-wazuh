# Lab SOC — GNS3 · FortiGate · Wazuh · Kali

Laboratoire SOC construit de bout en bout dans un environnement virtualisé et isolé :
un pare-feu **FortiGate** segmente trois zones réseau, un SIEM **Wazuh** collecte et
analyse les journaux, et une machine **Kali Linux** joue le rôle de l'attaquant.
Trois scénarios d'attaque sont rejoués, détectés ou journalisés, puis qualifiés, et une
**règle de détection Wazuh personnalisée** vient combler un angle mort identifié pendant l'analyse.

> Projet d'apprentissage personnel, à des fins pédagogiques, dans un lab fermé.

---

## Objectif

- Construire une architecture réseau segmentée (WAN / LAN / DMZ) derrière un pare-feu.
- Centraliser les journaux dans un SIEM (Wazuh) depuis deux sources : le pare-feu
  (syslog) et un agent installé sur un serveur.
- Rejouer des attaques réalistes depuis Kali, puis **détecter, analyser et qualifier**
  les alertes comme le ferait un analyste SOC de niveau 1.
- Aller au-delà des règles par défaut en **écrivant une règle de détection** adaptée
  au besoin.

---

## Environnement du lab

| Élément | Détail |
|---|---|
| Hyperviseur | VMware Workstation Pro + GNS3 VM (KVM) |
| Orchestration réseau | GNS3 2.2.61 |
| Pare-feu | FortiGate-VM 7.4.12 (licence d'évaluation permanente : 3 interfaces, 3 règles) |
| SIEM | Wazuh 4.14.9 (OVA all-in-one, Amazon Linux 2023) |
| Serveur cible (DMZ) | Ubuntu 24.04 LTS (image cloud, Ubuntu Cloud Guest) + nginx + OpenSSH + agent Wazuh |
| Attaquant | Kali Linux (conteneur) |
| Hôte | Windows 11, poste unique |

**Pourquoi l'OVA Wazuh plutôt qu'une installation manuelle ?** Wazuh repose sur trois
composants (indexer, serveur, dashboard) : les installer et les faire dialoguer un à un,
c'est autant d'étapes et de points de panne supplémentaires. L'OVA officielle « all-in-one »
arrive déjà assemblée et prête à démarrer. Sur un poste unique aux ressources limitées, ce
choix m'a permis de concentrer mon temps sur le cœur du projet — la segmentation, la
collecte des logs et la détection — plutôt que sur l'installation du SIEM lui-même.

---

## Architecture

![Architecture du lab](architecture-v3.svg)

**Plan d'adressage**

| Zone | Réseau | Hôtes |
|---|---|---|
| WAN (Internet simulé) | 192.168.42.0/24 | Nœud NAT (passerelle .1), FortiGate port1 (.10), Kali (.20), VIP du serveur DMZ (.11) |
| LAN | 192.168.1.0/24 | FortiGate port2 (.1), Wazuh (.20), poste de test VPCS (.10) |
| DMZ | 10.10.10.0/24 | FortiGate port3 (.1), serveur web+SSH (.10) |
| Gestion (hors bande) | 192.168.252.0/24 | Carte dédiée de Wazuh (.50), accès au dashboard depuis l'hôte |

**Pare-feu FortiGate — 3 règles (toutes journalisées)**

1. `WAN → DMZ` : publication du serveur web via une **VIP** (192.168.42.11 → 10.10.10.10), services HTTP, HTTPS, SSH.
2. `DMZ → LAN` : uniquement le serveur DMZ vers Wazuh, ports 1514-1515 (agent), sans NAT — principe du moindre privilège.
3. `LAN + DMZ → Internet` : DNS, HTTP, HTTPS, PING, NTP, avec NAT.

Tout le reste est refusé par la politique implicite, **journalisée** (`fwpolicy-implicit-log`).
Le dashboard Wazuh est consulté par un **réseau de gestion hors bande**, indépendant du pare-feu.

![VIP et règle de publication du serveur DMZ](captures/fortigate-vip-regle1.png)

---

## Collecte des journaux

- **FortiGate → Wazuh** en **syslog (UDP 514)** : Wazuh n'accepte que l'adresse du
  pare-feu et écoute uniquement sur la carte LAN.
- **Serveur DMZ → Wazuh** via un **agent Wazuh** (enrôlement 1515, événements 1514),
  dont le trafic est autorisé par la règle 2 et visible dans les logs du pare-feu.

Le SIEM surveille donc trois sources : le serveur Wazuh lui-même (agent local), le
FortiGate (sans agent, par syslog) et le serveur DMZ (agent dédié).

---

## Scénarios d'attaque et détection

Chaque attaque est lancée depuis Kali, puis analysée dans le dashboard Wazuh.

### 1. Reconnaissance — scan de ports (MITRE **T1595**)

`nmap -sV` contre le serveur publié. Détecté **sur deux sources indépendantes** :
- le **FortiGate** (règle 81619, corrélation d'une rafale de connexions vers des ports variés, toutes refusées) ;
- l'**agent du serveur** (règle 31101, nginx répondant « 400 » aux sondes de nmap).

Résultat du scan : **22 (SSH)** et **80 (HTTP)** ouverts, **996 ports filtrés**.

![Scénario 1 — reconnaissance](captures/scenario1-reconnaissance-nmap-wazuh.png)

### 2. Brute force SSH → compromission (MITRE **T1110 → T1078**)

`hydra` contre le compte de test exposé en SSH. `hydra` **trouve le mot de passe** (par de
brèves tentatives d'authentification, sans ouvrir de session). La chronologie reconstruite
dans Wazuh montre ensuite la **signature complète d'une compromission** : rafale d'échecs
(`5760` / `5503`), puis une **connexion SSH depuis Kali** avec le mot de passe trouvé,
**authentification réussie (5715)** et **ouverture de session interactive (5501)** — un
shell réellement obtenu sur le serveur.

> La création du compte de test (par l'administrateur du lab, via `sudo` — détecté par la
> règle `5402`) a elle-même déclenché une alerte `5902 New user added` (niveau 8) : en
> conditions réelles, un ajout de compte imprévu est un signal fort de compromission.

![Scénario 2 — brute force](captures/scenario2-bruteforce-hydra-wazuh.png)
![Scénario 2 — session compromise](captures/scenario2-compromission-ssh-session.png)

### 3. Tentative d'accès au LAN — bloquée par la segmentation

Depuis Kali, tentative d'atteindre le réseau interne (`ping` + `nmap` vers le LAN).
Le FortiGate **refuse et journalise** toutes les tentatives (`srcintf=port1 → dstintf=port2`,
`action=deny`). **La segmentation contient l'attaquant dans la zone exposée.**

**Angle mort identifié :** prises une à une, ces tentatives discrètes passent **sous le
seuil** de la règle de corrélation par défaut — le pare-feu bloque et enregistre, mais le
SIEM ne lève **aucune alerte**. C'est le point de départ de la règle personnalisée ci-dessous.

---

## Règle de détection personnalisée (100100)

Pour combler cet angle mort, une règle locale (`local_rules.xml`) alerte sur **toute
traversée interdite WAN → LAN**, dès la première tentative. Logique de la règle :

```xml
<group name="fortigate,lab,">
  <rule id="100100" level="10">
    <if_sid>81618</if_sid>                     <!-- règle de trafic FortiGate -->
    <field name="srcintf">port1</field>        <!-- venant du WAN -->
    <field name="dstintf">port2</field>        <!-- vers le LAN -->
    <description>Lab: tentative d'acces au LAN interne depuis l'exterieur (bloquee par le FortiGate) - $(srcip) vers $(dstip)</description>
    <mitre>
      <id>T1046</id>                            <!-- Network Service Discovery -->
    </mitre>
  </rule>
</group>
```

Démarche d'ingénierie de détection :
- la règle parente (`if_sid` 81618) a été **trouvée dans le jeu de règles FortiGate** de Wazuh, pas devinée ;
- le filtrage se fait sur la **traversée de zones** (`srcintf`/`dstintf`), car le champ `action` est réservé par Wazuh ;
- la règle a été **validée avec `wazuh-logtest`** avant activation, puis **confirmée en production** (alertes de niveau 10 après rejeu du scénario 3).

> **Notes d'honnêteté :**
> - La règle détecte une tentative **bloquée**, sans exploitation réussie. Le classement
>   MITRE le plus juste est **`T1046`** (découverte de services réseau) et non `T1210`
>   (qui suppose une exploitation). La version déployée sur la VM porte encore `T1210` ;
>   le bloc ci-dessus montre la **version corrigée** (`T1046`).
> - Ce bloc reproduit la logique de la règle ; se référer à `local_rules.xml` sur le SIEM
>   pour la version exacte en service.

![Détection par la règle personnalisée 100100](captures/detection-regle-personnalisee-100100.png)

---

## Qualification d'alertes (triage)

Trois alertes ont été qualifiées avec la méthode **Quoi ? → Où et quand ? → Qui et d'où ? → Est-ce normal ?** :

| Alerte | Type | Verdict |
|---|---|---|
| `5715` connexion SSH réussie | Événement d'authentification | Légitime (administration) |
| `19004` score CIS < 50 % | État / conformité | Vrai constat de conformité (VM de lab non durcie) |
| `81606` échec de connexion admin | Événement d'authentification | Légitime (erreur de manipulation, nom d'utilisateur invalide) |

Points de méthode relevés : différencier une alerte d'**événement** (avec un « qui » et un
« d'où ») d'une alerte d'**état** (référentiel et score) ; vérifier le **fuseau horaire** des
horodatages avant toute corrélation ; distinguer `name_invalid` (énumération de comptes) de
`passwd_invalid` (brute force).

---

## Faiblesses introduites volontairement

Pour rendre le scénario 2 réaliste, deux faiblesses ont été ajoutées **volontairement et
uniquement dans ce lab fermé**, puis **retirées en fin d'exercice** :
- authentification SSH par mot de passe activée sur le serveur DMZ (désactivée par défaut sur l'image cloud) ;
- un compte de test au mot de passe faible, servant de cible.

Aucun identifiant réel, aucun secret et aucun système de production n'est concerné.

---

## Enseignements

- **Corréler, c'est voir la même attaque depuis deux angles.** Le scan et le brute force
  laissaient des traces à la fois dans le pare-feu (syslog) et dans l'agent du serveur.
  Croiser ces deux sources, plutôt que de les lire séparément, est au cœur du travail d'analyste.
- **Bloquer n'est pas détecter.** Le FortiGate arrêtait et journalisait les tentatives
  d'accès au LAN, mais le SIEM ne levait aucune alerte tant qu'elles restaient sous le
  seuil des règles par défaut. C'est ce qui m'a conduit à écrire ma propre règle (100100).
- **Un SIEM vaut ce que valent ses horloges.** Le FortiGate était à l'heure du Pacifique,
  Wazuh en UTC : sans synchronisation NTP et sans fuseaux cohérents, la corrélation des
  événements devient fausse. Le lab a même détecté que sa propre politique de filtrage
  empêchait le NTP.
- **Dimensionner compte.** Faire tenir pare-feu + SIEM + serveur + attaquant sur un seul
  portable de 16 Go a demandé des arbitrages réels : réglage de la mémoire de Wazuh, Kali
  en conteneur, extinction sélective des machines. C'est une contrainte que l'on retrouve
  en vrai.
- **La rigueur de détection s'apprend dans les détails.** Vérifier la règle parente dans le
  jeu de règles officiel, tester avec `wazuh-logtest` avant de mettre en production, et ne
  pas sur-classer une alerte dans MITRE : une tentative bloquée n'est pas une exploitation réussie.

---

## Contenu du dépôt

| Fichier | Description |
|---|---|
| `architecture-v3.svg` | Schéma de l'architecture (zones, adressage, règles) |
| `captures/` | Captures d'écran des scénarios et des détections |
| `FortiGate-guide-commandes.pdf` | Guide des commandes FortiGate utilisées dans le lab |

---

## Périmètre (ce qui N'est PAS dans ce lab)

Pour rester exact : ce lab utilise **un seul pare-feu (FortiGate)**. Il n'inclut pas de
second pare-feu, ni de réponse active automatisée, ni d'agent sur le poste LAN
(un simple VPCS de test). Ces extensions sont envisageables par la suite.

---

## Avertissement

Projet réalisé **à des fins pédagogiques**, dans un **environnement virtuel isolé**.
Toutes les attaques ont été menées contre mes propres machines de lab. Aucune action n'a
visé un système réel ou un tiers.
