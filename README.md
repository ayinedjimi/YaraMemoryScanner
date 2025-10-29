# 🚀 YARA Memory Scanner


**Version:** 3.0
**Partie de:** WinToolsSuite
**Objectif:** Scanner la mémoire de processus actifs avec règles YARA pour détection IOCs et malware

---

# 🚀 Lister processus

# 🚀 Exemple: notepad.exe PID 1234

## 📋 Description

**YARA Memory Scanner** est un outil forensics permettant de scanner la **mémoire vive** des processus Windows avec des **règles YARA** personnalisées. Il détecte signatures malware, shellcode, strings suspectes et IOCs directement dans la RAM, permettant l'identification de menaces fileless ou en cours d'exécution.

### Format Règles YARA Simplifié

Cette implémentation utilise un **moteur YARA simplifié** pour éviter les dépendances externes. Pour une intégration complète avec `libyara` officielle, voir section "Intégration libyara Complète".

- --


## ✨ Fonctionnalités Principales

### 1. Scan Mémoire Processus

#### Régions Scannées
- **MEM_COMMIT** : Mémoire allouée active
- **Protections** : PAGE_READONLY, PAGE_READWRITE, PAGE_EXECUTE_READ, PAGE_EXECUTE_READWRITE
- **Exclusion** : MEM_RESERVE, MEM_FREE (non utilisés)

#### Algorithme
```
Pour chaque région mémoire du processus:
  VirtualQueryEx() → Infos région
  Si MEM_COMMIT ET protection lecture:
    ReadProcessMemory() → Buffer
    Pour chaque règle YARA:
      Rechercher patterns strings/hex
      Si match:
        Enregistrer offset + contexte
```

### 2. Moteur YARA Simplifié

#### Règles Supportées

**Format** :
```yara
rule NomRègle {
    strings:
        $string1 = "texte à rechercher"
        $string2 = "autre pattern"
        $hex1 = { 4D 5A 90 00 }  // MZ header (hex)
    condition:
        any of them
}
```

#### Limitations
- Pas de regex complexes (uniquement strings littérales)
- Pas de conditions avancées (all, x of them, filesize, etc.)
- Hex patterns simples uniquement (pas de wildcards `??`)

#### Avantages
- **Aucune dépendance externe** (libyara pas nécessaire)
- Compilation simple (headers C++ standard uniquement)
- Performance acceptable pour cas d'usage forensics

### 3. Détection et Contexte

#### Informations Extraites
- **PID** : Processus scanné
- **ProcessName** : Nom exécutable
- **RuleName** : Règle YARA matchée
- **Offset** : Adresse mémoire virtuelle du match
- **StringMatched** : Pattern trouvé
- **Context** : 128 bytes autour du match (hex)
- **Severity** : INFO/LOW/MEDIUM/HIGH/CRITICAL

#### Extraction Contexte
```
Match à offset 0x12345678
Contexte: [0x12345678 - 64, 0x12345678 + 64]
→ Permet analyse manuelle du code/data environnant
```

### 4. Interface Graphique

#### Contrôles
- **PID Cible** : Input manuel PID
- **Charger Règles** : Fichier `.yar` ou `.yara`
- **Sélectionner Processus** : Valider PID
- **Scanner Mémoire** : Lance scan (threading)
- **Dump Région Match** : (Réservé future)
- **Exporter** : CSV avec tous matches

#### ListView 7 Colonnes
- **PID** : Processus
- **ProcessName** : Nom
- **RuleName** : Règle matchée
- **Offset** : Adresse virtuelle
- **StringMatched** : Pattern
- **Contexte** : Hex preview (16 premiers bytes)
- **Severity** : Criticité

- --


## Architecture Technique

### Technologies

- **Langage** : C++ moderne (C++17)
- **APIs Windows** :
  - `VirtualQueryEx` : Énumération régions mémoire
  - `ReadProcessMemory` : Lecture RAM processus
  - `OpenProcess` : Handle processus (PROCESS_VM_READ)

### Structures de Données

```cpp
struct SimpleYaraRule {
    wstring name;
    vector<wstring> strings;       // Patterns texte
    vector<wstring> hexPatterns;   // Patterns hex
    MatchSeverity severity;
};

struct YaraMatch {
    DWORD pid;
    wstring processName;
    wstring ruleName;
    size_t offset;                 // Adresse virtuelle
    wstring stringMatched;
    vector<BYTE> context;          // 128 bytes contexte
    MatchSeverity severity;
};
```

### Algorithme Pattern Matching

```cpp
// Recherche naïve O(n*m) - suffisant pour forensics
for (size_t i = 0; i <= buffer.size() - pattern.size(); ++i) {
    if (memcmp(buffer + i, pattern, pattern.size()) == 0) {
        match_found_at(i);
    }
}
```

- --


## Compilation

### Prérequis

- Windows SDK 10.0+
- Visual Studio 2019/2022 (MSVC)
- C++17 minimum
- **Pas de libyara nécessaire** (moteur simplifié)

### Build Automatique

```batch
go.bat
```

### Build Manuelle

```batch
cl.exe /W4 /EHsc /O2 /std:c++17 /D_UNICODE /DUNICODE ^
    /Fe:YaraMemoryScanner.exe YaraMemoryScanner.cpp ^
    /link comctl32.lib psapi.lib user32.lib gdi32.lib comdlg32.lib ^
          /SUBSYSTEM:WINDOWS
```

- --


## 🚀 Utilisation

### Préparation Règles YARA

#### Exemple 1 : Détection MZ Header (PE en mémoire)

**Fichier `pe_detection.yar`** :
```yara
rule PE_InMemory {
    strings:
        $mz = { 4D 5A }  // "MZ" en hex
        $pe = "PE\x00\x00"
    condition:
        any of them
}
```

#### Exemple 2 : Détection Malware Strings

**Fichier `malware_strings.yar`** :
```yara
rule SuspiciousStrings {
    strings:
        $cmd1 = "powershell.exe"
        $cmd2 = "cmd.exe /c"
        $url1 = "http://evil.com"
        $reg1 = "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run"
    condition:
        any of them
}
```

#### Exemple 3 : Shellcode Patterns

**Fichier `shellcode.yar`** :
```yara
rule Shellcode_CreateProcess {
    strings:
        $api1 = "kernel32.dll"
        $api2 = "CreateProcessA"
        $api3 = "VirtualAlloc"
        $hex1 = { 55 8B EC }  // Function prologue
    condition:
        any of them
}
```

### Workflow Scan Mémoire

#### 1. Identifier Processus Cible

```powershell
Get-Process | Select-Object Name, Id

```

#### 2. Lancer Scanner

```
1. Lancer YaraMemoryScanner.exe
2. Cliquer "Charger Règles" → Sélectionner .yar
3. Entrer PID (ex: 1234) dans champ
4. Cliquer "Sélectionner Processus"
5. Cliquer "Scanner Mémoire"
6. Analyser matches dans ListView
```

#### 3. Analyser Résultats

**Match HIGH Severity** :
```
PID: 1234
ProcessName: malware.exe
RuleName: SuspiciousStrings
Offset: 0x00007FF7A1230000
StringMatched: http://evil.com
Context: 48 74 74 70 3A 2F 2F 65 76 69 6C 2E 63 6F 6D ...
Severity: HIGH
```

**Interprétation** : Malware avec URL C2 en mémoire.

#### 4. Export Investigation

```
Cliquer "Exporter"
→ Sauvegarder yara_matches.csv
→ Ouvrir dans Excel/LibreOffice
→ Filtrer par Severity >= MEDIUM
→ Documenter pour rapport incident
```

- --


## 💡 Exemples de Règles Avancées

### Détection WannaCry Ransomware

```yara
rule WannaCry_Indicators {
    strings:
        $str1 = "tasksche.exe"
        $str2 = "WNcry@2ol7"
        $str3 = ".WNCRY"
        $url1 = "iuqerfsodp9ifjaposdfjhgosurijfaewrwergwea.com"
    condition:
        any of them
}
```

### Détection Mimikatz

```yara
rule Mimikatz_Memory {
    strings:
        $str1 = "sekurlsa::logonpasswords"
        $str2 = "lsadump::sam"
        $str3 = "kerberos::golden"
        $dll1 = "mimidrv.sys"
    condition:
        any of them
}
```

### Détection Meterpreter Shellcode

```yara
rule Meterpreter_Stager {
    strings:
        $hex1 = { FC E8 82 00 00 00 }  // Stager prologue
        $str1 = "ws2_32.dll"
        $str2 = "WSAStartup"
    condition:
        any of them
}
```

- --


## Intégration libyara Complète (Avancé)

### Option 1 : Statique (Recommandé)

```batch
REM 1. Télécharger libyara source
git clone https://github.com/VirusTotal/yara.git

REM 2. Compiler libyara.lib
cd yara
mkdir build && cd build
cmake -G "Visual Studio 17 2022" ..
msbuild yara.sln /p:Configuration=Release

REM 3. Copier libyara.lib + headers dans projet
copy yara\build\Release\libyara.lib WinToolsSuite\YaraMemoryScanner\
copy yara\libyara\include\yara.h WinToolsSuite\YaraMemoryScanner\

REM 4. Modifier YaraMemoryScanner.cpp
#include <yara.h>
#pragma comment(lib, "libyara.lib")

// Utiliser yr_rules_load(), yr_rules_scan_mem(), etc.
```

### Option 2 : Dynamique

```cpp
// LoadLibrary sur yara.dll
HMODULE hYara = LoadLibraryW(L"yara.dll");
if (hYara) {
    auto yr_initialize = (int(*)())GetProcAddress(hYara, "yr_initialize");
    auto yr_rules_scan_mem = ...;
    // Utiliser APIs YARA officielles
}
```

### Avantages libyara Complète

- **Regex avancées** : Support complet YARA syntax
- **Performance** : Moteur optimisé Aho-Corasick
- **Conditions complexes** : `all of them`, `x of ($str*)`, etc.
- **Modules** : PE, ELF parsing intégré

- --


## Limitations et Considérations

### Limitations Moteur Simplifié

- **Pas de wildcards** : `{ 4D 5A ?? ?? }` non supporté
- **Pas de regex** : `/https?:\/\/.+/` impossible
- **Conditions basiques** : Seulement `any of them` implicite
- **Performance** : Recherche naïve O(n*m)

### Limitations Générales

- **Privilèges** : PROCESS_VM_READ nécessaire (admin pour processus SYSTEM)
- **AntiVirus** : Peut bloquer ReadProcessMemory (whitelisting nécessaire)
- **Processus 64-bit** : Scanner doit être 64-bit pour processus 64-bit
- **ASLR** : Offsets mémoire changent à chaque exécution

### Faux Positifs Possibles

- Strings légitimes (URLs, commandes système)
- DLLs système en mémoire (kernel32.dll, etc.)
- **Mitigation** : Règles précises, vérification contexte

- --


## Techniques MITRE ATT&CK

### T1055 : Process Injection
- Détection shellcode/DLL injectées via patterns hex

### T1027 : Obfuscated Files or Information
- Détection strings encodées/obfusquées en mémoire

### T1140 : Deobfuscate/Decode Files or Information
- Capture contenu déchiffré en RAM (après décodage malware)

- --


## 🔗 Ressources YARA

### Documentation Officielle

- [YARA Documentation](https://yara.readthedocs.io/)
- [Writing YARA Rules](https://yara.readthedocs.io/en/stable/writingrules.html)
- [libyara API](https://yara.readthedocs.io/en/stable/capi.html)

### Repositories Règles

- **Awesome YARA** : [https://github.com/InQuest/awesome-yara](https://github.com/InQuest/awesome-yara)
- **YARA-Rules** : [https://github.com/Yara-Rules/rules](https://github.com/Yara-Rules/rules)
- **Florian Roth** : [https://github.com/Neo23x0/signature-base](https://github.com/Neo23x0/signature-base)

- --


## 🔧 Troubleshooting

### Erreur "Impossible d'ouvrir le processus"

**Cause** : Droits insuffisants (processus SYSTEM/Protected)

**Solution** :
```batch
REM Lancer en administrateur
runas /user:Administrator YaraMemoryScanner.exe

REM Ou désactiver protection (processus non-système)
```

### Scan très lent (>5 minutes)

**Cause** : Processus avec beaucoup de mémoire (browsers, etc.)

**Solution** : Limiter régions scannées (modifier code) ou utiliser règles spécifiques

### Aucun match mais malware présent

**Cause** : Règles trop spécifiques ou malware obfusqué

**Solution** : Utiliser règles génériques (ex: MZ header) puis affiner

- --


## 👤 Auteur et Licence

**Développé par** : WinToolsSuite Team
**Version** : 3.0
**Licence** : Usage libre pour forensics et threat hunting

- --


## Support

Pour bugs ou questions :
- Vérifier format règles YARA (syntaxe simplifiée)
- Tester avec règles basiques (MZ header)
- Consulter documentation YARA officielle pour migration libyara

**Note** : Outil destiné à professionnels forensics et malware analysts. Utilisation responsable requise.


- --

<div align="center">

**⭐ Si ce projet vous plaît, n'oubliez pas de lui donner une étoile ! ⭐**

</div>

- --

<div align="center">

**⭐ Si ce projet vous plaît, n'oubliez pas de lui donner une étoile ! ⭐**

</div>

- --

<div align="center">

**⭐ Si ce projet vous plaît, n'oubliez pas de lui donner une étoile ! ⭐**

</div>

- --

<div align="center">

**⭐ Si ce projet vous plaît, n'oubliez pas de lui donner une étoile ! ⭐**

</div>

---

<div align="center">

**⭐ Si ce projet vous plaît, n'oubliez pas de lui donner une étoile ! ⭐**

</div>