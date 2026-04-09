# NetSentinel — Analyseur de Logs & IDS

NetSentinel est un outil Java d'analyse forensique et de détection d'intrusion (IDS) développé dans le cadre du projet de Cybersécurité B2.
Conçu pour les analystes SOC, il permet de parser des fichiers de logs de serveurs web (Apache/Nginx), d'identifier des comportements malveillants et de générer automatiquement un rapport d'alertes ainsi que des règles de pare-feu défensives.

## Fonctionnalités
Parsing de logs web — Extraction des données depuis le format Apache Combined Log à l'aide d'expressions régulières (Regex).

 Dashboard analytique — Génération de statistiques détaillées (Top IPs, distribution des codes HTTP, Top URLs, Top User-Agents).

 Détection multi-menaces — Identification d'attaques variées grâce à des détecteurs spécialisés 

- Injections SQL

- Tentatives de Brute-Force

- Scans de vulnérabilités (répertoires sensibles & outils automatisés)

 Attaques de déni de service (DDoS ciblé et distribué)

 Corrélation d'alertes — Système de scoring qui augmente automatiquement la sévérité d'une menace (jusqu'à CRITICAL) si une même IP déclenche plusieurs détecteurs.

 Génération de contre-mesures — Création automatique d'un rapport de sécurité (rapport_securite.txt) et d'un script de blocage (iptables_rules.sh) pour les IPs dangereuses.

 Whitelisting — Système de liste blanche (whitelist.txt) pour éviter les faux positifs sur les administrateurs légitimes.

## Stack technique

Langage : Java 17+ (utilisation des records et java.time)
Build & Dépendances : Maven
Tests unitaires : JUnit 5 (junit-jupiter-api)
Analyse textuelle : Expressions Régulières (java.util.regex)
Encodage cible : UTF-8

## Arborescence du projet
```
NetSentinel/
├── pom.xml                                # Fichier de configuration Maven
├── README.md                              # Documentation du projet
├── access_log_clean.txt                   # Logs de test (Trafic légitime)
├── access_log_attack.txt                  # Logs de test (Attaques cachées)
├── whitelist.txt                          # Liste des IPs ignorées par l'IDS
│
├── src/main/java/com/netsentinel/
│   ├── App.java                           # Point d'entrée principal (Main)
│   ├── core/
│   │   ├── LogParser.java                 # Moteur de parsing Regex
│   │   ├── Dashboard.java                 # Calcul et affichage des statistiques
│   │   └── WhitelistManager.java          # Gestion de la liste blanche
│   ├── detectors/
│   │   ├── ThreatDetector.java            # Interface commune des détecteurs
│   │   ├── BruteForceDetector.java        # Détection de fenêtres de connexions échouées
│   │   ├── DdosDetector.java              # Détection de requêtes volumétriques
│   │   ├── ScanDetector.java              # Recherche de patterns d'outils et erreurs 404
│   │   └── SqlInjectionDetector.java      # Identification de payloads SQLi
│   ├── models/
│   │   ├── Alert.java                     # Record représentant une alerte de sécurité
│   │   ├── LogEntry.java                  # Record représentant une ligne de log
│   │   └── Severity.java                  # Enumération (INFO, LOW, MEDIUM, HIGH, CRITICAL)
│   └── reports/
│       └── ReportGenerator.java           # Corrélation et écriture des fichiers de sortie
│
└── src/test/java/com/netsentinel/
    └── NetSentinelTests.java              # Classe de tests unitaires (JUnit)
```

## Installation & Exécution
Prérequis

- Java Development Kit (JDK) 17 ou supérieur.

- Apache Maven installé et configuré dans votre PATH.

### Étapes

1. Cloner ou extraire le projet dans le dossier de votre choix :

```
cd chemin/vers/NetSentinel
```

2. Compiler le projet et lancer les tests unitaires via Maven :

```
mvn clean package
```

3. Lancer l'application (En forçant l'encodage UTF-8 pour un affichage parfait dans le terminal) :

```
java -Dfile.encoding=UTF-8 -cp target/netsentinel-1.0.jar com.netsentinel.App
```

*(Note : Pour tester la détection d'attaques, modifiez la cible du fichier dans App.java pour pointer vers access_log_attack.txt avant de recompiler).*

## Logique de Détection (Threat Models)

Le système implémente plusieurs seuils et règles de détection :

Brute-Force : > 10 réponses 401/403 depuis une IP en 5 min (MEDIUM). > 50 tentatives (HIGH).

SQL Injection : Détection de patterns suspects (UNION, SELECT, ' OR 1=1, --) dans les URLs.

DDoS (Ciblé) : IP dépassant 10x la moyenne du trafic global sur une fenêtre de 10 secondes.

DDoS (Distribué) : Volume global du réseau dépassant 50x la moyenne sur 10 secondes.

Gemini a dit

Voici une proposition de README.md complet, structuré et professionnel pour votre projet NetSentinel, en reprenant l'esthétique et la clarté de votre exemple.
🛡️ NetSentinel — Analyseur de Logs & IDS

NetSentinel est un outil Java d'analyse forensique et de détection d'intrusion (IDS) développé dans le cadre du projet de Cybersécurité B1.
Conçu pour les analystes SOC, il permet de parser des fichiers de logs de serveurs web (Apache/Nginx), d'identifier des comportements malveillants et de générer automatiquement un rapport d'alertes ainsi que des règles de pare-feu défensives.
🚀 Fonctionnalités

    Parsing de logs web — Extraction des données depuis le format Apache Combined Log à l'aide d'expressions régulières (Regex).

    Dashboard analytique — Génération de statistiques détaillées (Top IPs, distribution des codes HTTP, Top URLs, Top User-Agents).

    Détection multi-menaces — Identification d'attaques variées grâce à des détecteurs spécialisés :

        Injections SQL

        Tentatives de Brute-Force

        Scans de vulnérabilités (répertoires sensibles & outils automatisés)

        Attaques de déni de service (DDoS ciblé et distribué)

    Corrélation d'alertes — Système de scoring qui augmente automatiquement la sévérité d'une menace (jusqu'à CRITICAL) si une même IP déclenche plusieurs détecteurs.

    Génération de contre-mesures — Création automatique d'un rapport de sécurité (rapport_securite.txt) et d'un script de blocage (iptables_rules.sh) pour les IPs dangereuses.

    Whitelisting — Système de liste blanche (whitelist.txt) pour éviter les faux positifs sur les administrateurs légitimes.

🛠️ Stack technique
Composant	Technologie
Langage	Java 17+ (utilisation des records et java.time)
Build & Dépendances	Maven
Tests unitaires	JUnit 5 (junit-jupiter-api)
Analyse textuelle	Expressions Régulières (java.util.regex)
Encodage cible	UTF-8
📁 Arborescence du projet
Plaintext

NetSentinel/
├── pom.xml                                # Fichier de configuration Maven
├── README.md                              # Documentation du projet
├── access_log_clean.txt                   # Logs de test (Trafic légitime)
├── access_log_attack.txt                  # Logs de test (Attaques cachées)
├── whitelist.txt                          # Liste des IPs ignorées par l'IDS
│
├── src/main/java/com/netsentinel/
│   ├── App.java                           # Point d'entrée principal (Main)
│   ├── core/
│   │   ├── LogParser.java                 # Moteur de parsing Regex
│   │   ├── Dashboard.java                 # Calcul et affichage des statistiques
│   │   └── WhitelistManager.java          # Gestion de la liste blanche
│   ├── detectors/
│   │   ├── ThreatDetector.java            # Interface commune des détecteurs
│   │   ├── BruteForceDetector.java        # Détection de fenêtres de connexions échouées
│   │   ├── DdosDetector.java              # Détection de requêtes volumétriques
│   │   ├── ScanDetector.java              # Recherche de patterns d'outils et erreurs 404
│   │   └── SqlInjectionDetector.java      # Identification de payloads SQLi
│   ├── models/
│   │   ├── Alert.java                     # Record représentant une alerte de sécurité
│   │   ├── LogEntry.java                  # Record représentant une ligne de log
│   │   └── Severity.java                  # Enumération (INFO, LOW, MEDIUM, HIGH, CRITICAL)
│   └── reports/
│       └── ReportGenerator.java           # Corrélation et écriture des fichiers de sortie
│
└── src/test/java/com/netsentinel/
    └── NetSentinelTests.java              # Classe de tests unitaires (JUnit)

⚙️ Installation & Exécution
Prérequis

    Java Development Kit (JDK) 17 ou supérieur.

    Apache Maven installé et configuré dans votre PATH.

Étapes

    Cloner ou extraire le projet dans le dossier de votre choix :
    Bash

    cd chemin/vers/NetSentinel

    Compiler le projet et lancer les tests unitaires via Maven :
    Bash

    mvn clean package

    Lancer l'application (En forçant l'encodage UTF-8 pour un affichage parfait dans le terminal) :
    Bash

    java -Dfile.encoding=UTF-8 -cp target/netsentinel-1.0.jar com.netsentinel.App

(Note : Pour tester la détection d'attaques, modifiez la cible du fichier dans App.java pour pointer vers access_log_attack.txt avant de recompiler).
🔐 Logique de Détection (Threat Models)

Le système implémente plusieurs seuils et règles de détection :
Menace	Règle de détection
Brute-Force	> 10 réponses 401/403 depuis une IP en 5 min (MEDIUM). > 50 tentatives (HIGH).
SQL Injection	Détection de patterns suspects (UNION, SELECT, ' OR 1=1, --) dans les URLs.
DDoS (Ciblé)	IP dépassant 10x la moyenne du trafic global sur une fenêtre de 10 secondes.
DDoS (Distribué)	Volume global du réseau dépassant 50x la moyenne sur 10 secondes.
Scan Vulnérabilité : Utilisation d'outils connus (sqlmap, nmap...) ou accès massif (>20) à des pages en 404.

## Analyse de sécurité et d'amélioration (Bilan)

Afin d'adopter une posture critique sur notre propre outil, voici les limites actuelles et propositions d'amélioration :

- Vulnérabilité ReDoS : L'outil utilise des expressions régulières lourdes. Un attaquant pourrait forger des requêtes (ex: User-Agent piégé) pour provoquer un Déni de Service (DoS) sur le moteur Java.

- Consommation Mémoire (RAM) : Actuellement, le LogParser charge tout le fichier en mémoire sous forme de List<LogEntry>. Pour des logs en production (plusieurs Go), il faudrait passer sur une architecture en Stream (lecture ligne par ligne).

- Contournement (Bypass) : L'outil cherche des payloads SQL en clair. Un attaquant utilisant de l'encodage URL (%27 pour ') ou Base64 contournera facilement SqlInjectionDetector. Une fonction de décodage et normalisation des URLs doit être ajoutée avant l'analyse.