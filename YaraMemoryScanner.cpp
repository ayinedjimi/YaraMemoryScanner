/*
 * YaraMemoryScanner - Scanner mémoire processus avec règles YARA
 * Partie de WinToolsSuite v3.0
 *
 * Scanner la mémoire de processus actifs avec règles YARA pour détecter :
 * - IOCs (Indicators of Compromise)
 * - Signatures malware
 * - Patterns shellcode
 * - Strings suspectes en mémoire
 *
 * NOTE: Cette implémentation utilise une API YARA simplifiée.
 * Pour intégration complète libyara, voir README.
 */

#define UNICODE
#define _UNICODE
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0601

#include <windows.h>
#include <commctrl.h>
#include <tlhelp32.h>
#include <psapi.h>
#include <vector>
#include <string>
#include <fstream>
#include <algorithm>
#include <regex>

#pragma comment(lib, "comctl32.lib")
#pragma comment(lib, "psapi.lib")

// IDs des contrôles
#define IDC_LISTVIEW        1001
#define IDC_BTN_LOAD_RULES  1002
#define IDC_BTN_SELECT_PID  1003
#define IDC_BTN_SCAN        1004
#define IDC_BTN_DUMP        1005
#define IDC_BTN_EXPORT      1006
#define IDC_EDIT_PID        1007
#define IDC_STATUS          1008

// Colonnes ListView
enum {
    COL_PID = 0,
    COL_PROCESS_NAME,
    COL_RULE_NAME,
    COL_OFFSET,
    COL_STRING_MATCHED,
    COL_CONTEXT,
    COL_SEVERITY
};

// Sévérité match
enum MatchSeverity {
    SEVERITY_INFO = 0,
    SEVERITY_LOW,
    SEVERITY_MEDIUM,
    SEVERITY_HIGH,
    SEVERITY_CRITICAL
};

// Structure pour une règle YARA simplifiée
struct SimpleYaraRule {
    std::wstring name;
    std::vector<std::wstring> strings;
    std::vector<std::wstring> hexPatterns;
    MatchSeverity severity;
    std::wstring description;
};

// Structure pour un match
struct YaraMatch {
    DWORD pid;
    std::wstring processName;
    std::wstring ruleName;
    size_t offset;
    std::wstring stringMatched;
    std::vector<BYTE> context;
    MatchSeverity severity;
};

// Variables globales
HWND g_hListView = nullptr;
HWND g_hStatus = nullptr;
HWND g_hEditPid = nullptr;
std::vector<SimpleYaraRule> g_rules;
std::vector<YaraMatch> g_matches;
HFONT g_hFont = nullptr;
DWORD g_targetPid = 0;

// Conversion hex string vers bytes
std::vector<BYTE> HexStringToBytes(const std::wstring& hexStr) {
    std::vector<BYTE> bytes;
    for (size_t i = 0; i < hexStr.length(); i += 2) {
        if (i + 1 < hexStr.length()) {
            std::wstring byteStr = hexStr.substr(i, 2);
            BYTE b = (BYTE)wcstoul(byteStr.c_str(), nullptr, 16);
            bytes.push_back(b);
        }
    }
    return bytes;
}

// Parsing règles YARA simplifiées depuis fichier
bool LoadSimpleYaraRules(const std::wstring& filePath) {
    g_rules.clear();

    std::wifstream file(filePath);
    if (!file) return false;

    SimpleYaraRule currentRule;
    bool inRule = false;

    std::wstring line;
    while (std::getline(file, line)) {
        // Trim
        line.erase(0, line.find_first_not_of(L" \t\r\n"));
        line.erase(line.find_last_not_of(L" \t\r\n") + 1);

        if (line.empty() || line[0] == L'/' && line[1] == L'/') continue;

        // rule NomRègle
        if (line.find(L"rule ") == 0) {
            if (inRule) {
                g_rules.push_back(currentRule);
            }
            currentRule = SimpleYaraRule();
            currentRule.name = line.substr(5);
            size_t bracePos = currentRule.name.find(L'{');
            if (bracePos != std::wstring::npos) {
                currentRule.name = currentRule.name.substr(0, bracePos);
            }
            currentRule.severity = SEVERITY_MEDIUM;
            inRule = true;
        }
        // strings:
        else if (line.find(L"strings:") != std::wstring::npos) {
            continue;
        }
        // $string = "text"
        else if (line.find(L"$") == 0 && line.find(L"=") != std::wstring::npos) {
            size_t eqPos = line.find(L"=");
            std::wstring value = line.substr(eqPos + 1);
            value.erase(0, value.find_first_not_of(L" \t\""));
            value.erase(value.find_last_not_of(L" \t\"") + 1);

            if (line.find(L"{ ") != std::wstring::npos) {
                // Hex pattern
                size_t start = line.find(L"{ ") + 2;
                size_t end = line.find(L" }");
                if (end != std::wstring::npos) {
                    std::wstring hexPattern = line.substr(start, end - start);
                    // Supprimer espaces
                    hexPattern.erase(std::remove(hexPattern.begin(), hexPattern.end(), L' '), hexPattern.end());
                    currentRule.hexPatterns.push_back(hexPattern);
                }
            } else {
                currentRule.strings.push_back(value);
            }
        }
        // condition:
        else if (line.find(L"condition:") != std::wstring::npos) {
            continue;
        }
        // Fin règle
        else if (line == L"}") {
            if (inRule) {
                g_rules.push_back(currentRule);
                inRule = false;
            }
        }
    }

    if (inRule) {
        g_rules.push_back(currentRule);
    }

    file.close();
    return !g_rules.empty();
}

// Recherche pattern dans buffer
std::vector<size_t> FindPattern(const std::vector<BYTE>& buffer, const std::vector<BYTE>& pattern) {
    std::vector<size_t> matches;

    if (pattern.empty() || buffer.size() < pattern.size()) return matches;

    for (size_t i = 0; i <= buffer.size() - pattern.size(); ++i) {
        bool match = true;
        for (size_t j = 0; j < pattern.size(); ++j) {
            if (buffer[i + j] != pattern[j]) {
                match = false;
                break;
            }
        }
        if (match) {
            matches.push_back(i);
        }
    }

    return matches;
}

// Recherche string dans buffer
std::vector<size_t> FindString(const std::vector<BYTE>& buffer, const std::wstring& str) {
    std::vector<size_t> matches;

    if (str.empty()) return matches;

    // Convertir string en bytes (ASCII)
    std::vector<BYTE> pattern;
    for (wchar_t c : str) {
        if (c < 256) {
            pattern.push_back((BYTE)c);
        }
    }

    return FindPattern(buffer, pattern);
}

// Extraction contexte autour du match
std::vector<BYTE> ExtractContext(const std::vector<BYTE>& buffer, size_t offset, size_t contextSize = 128) {
    size_t start = (offset >= contextSize / 2) ? offset - contextSize / 2 : 0;
    size_t end = min(offset + contextSize / 2, buffer.size());

    return std::vector<BYTE>(buffer.begin() + start, buffer.begin() + end);
}

// Scan mémoire d'un processus
void ScanProcessMemory(DWORD pid, const std::wstring& processName) {
    HANDLE hProcess = OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, FALSE, pid);
    if (!hProcess) {
        SetWindowTextW(g_hStatus, L"Erreur: Impossible d'ouvrir le processus (droits insuffisants?)");
        return;
    }

    MEMORY_BASIC_INFORMATION mbi;
    LPVOID address = nullptr;
    size_t totalScanned = 0;
    int regionCount = 0;

    while (VirtualQueryEx(hProcess, address, &mbi, sizeof(mbi))) {
        // Scanner uniquement régions MEM_COMMIT avec protection lecture
        if (mbi.State == MEM_COMMIT &&
            (mbi.Protect == PAGE_READONLY ||
             mbi.Protect == PAGE_READWRITE ||
             mbi.Protect == PAGE_EXECUTE_READ ||
             mbi.Protect == PAGE_EXECUTE_READWRITE)) {

            std::vector<BYTE> buffer(mbi.RegionSize);
            SIZE_T bytesRead = 0;

            if (ReadProcessMemory(hProcess, mbi.BaseAddress, buffer.data(), mbi.RegionSize, &bytesRead)) {
                buffer.resize(bytesRead);
                totalScanned += bytesRead;

                // Appliquer toutes les règles
                for (const auto& rule : g_rules) {
                    // Scan strings
                    for (const auto& str : rule.strings) {
                        auto offsets = FindString(buffer, str);
                        for (auto offset : offsets) {
                            YaraMatch match;
                            match.pid = pid;
                            match.processName = processName;
                            match.ruleName = rule.name;
                            match.offset = (size_t)mbi.BaseAddress + offset;
                            match.stringMatched = str;
                            match.context = ExtractContext(buffer, offset);
                            match.severity = rule.severity;

                            g_matches.push_back(match);
                        }
                    }

                    // Scan hex patterns
                    for (const auto& hexPattern : rule.hexPatterns) {
                        auto pattern = HexStringToBytes(hexPattern);
                        auto offsets = FindPattern(buffer, pattern);
                        for (auto offset : offsets) {
                            YaraMatch match;
                            match.pid = pid;
                            match.processName = processName;
                            match.ruleName = rule.name;
                            match.offset = (size_t)mbi.BaseAddress + offset;
                            match.stringMatched = L"[Hex Pattern]";
                            match.context = ExtractContext(buffer, offset);
                            match.severity = rule.severity;

                            g_matches.push_back(match);
                        }
                    }
                }
            }

            regionCount++;
            if (regionCount % 100 == 0) {
                wchar_t status[256];
                wsprintfW(status, L"Scan en cours: %d régions, %zu MB...", regionCount, totalScanned / (1024 * 1024));
                SetWindowTextW(g_hStatus, status);
            }
        }

        address = (LPBYTE)mbi.BaseAddress + mbi.RegionSize;
    }

    CloseHandle(hProcess);

    wchar_t status[256];
    wsprintfW(status, L"Scan terminé: %zu match(es) trouvé(s) dans %zu MB", g_matches.size(), totalScanned / (1024 * 1024));
    SetWindowTextW(g_hStatus, status);
}

// Thread de scan
DWORD WINAPI ScanThread(LPVOID lpParam) {
    if (g_rules.empty()) {
        SetWindowTextW(g_hStatus, L"Erreur: Aucune règle chargée");
        return 1;
    }

    if (g_targetPid == 0) {
        SetWindowTextW(g_hStatus, L"Erreur: Aucun PID sélectionné");
        return 1;
    }

    // Obtenir nom processus
    HANDLE hSnapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (hSnapshot == INVALID_HANDLE_VALUE) {
        SetWindowTextW(g_hStatus, L"Erreur: Impossible d'énumérer les processus");
        return 1;
    }

    PROCESSENTRY32W pe32;
    pe32.dwSize = sizeof(pe32);
    std::wstring processName = L"(inconnu)";

    if (Process32FirstW(hSnapshot, &pe32)) {
        do {
            if (pe32.th32ProcessID == g_targetPid) {
                processName = pe32.szExeFile;
                break;
            }
        } while (Process32NextW(hSnapshot, &pe32));
    }
    CloseHandle(hSnapshot);

    g_matches.clear();
    ListView_DeleteAllItems(g_hListView);

    wchar_t status[256];
    wsprintfW(status, L"Scan mémoire PID %lu (%s)...", g_targetPid, processName.c_str());
    SetWindowTextW(g_hStatus, status);

    ScanProcessMemory(g_targetPid, processName);

    // Affichage dans ListView
    for (size_t i = 0; i < g_matches.size(); ++i) {
        const auto& match = g_matches[i];

        LVITEMW lvi = {};
        lvi.mask = LVIF_TEXT;
        lvi.iItem = static_cast<int>(i);

        wchar_t pidStr[32];
        wsprintfW(pidStr, L"%lu", match.pid);
        lvi.iSubItem = COL_PID;
        lvi.pszText = pidStr;
        ListView_InsertItem(g_hListView, &lvi);

        ListView_SetItemText(g_hListView, i, COL_PROCESS_NAME, const_cast<LPWSTR>(match.processName.c_str()));
        ListView_SetItemText(g_hListView, i, COL_RULE_NAME, const_cast<LPWSTR>(match.ruleName.c_str()));

        wchar_t offsetStr[32];
        wsprintfW(offsetStr, L"0x%p", (void*)match.offset);
        ListView_SetItemText(g_hListView, i, COL_OFFSET, offsetStr);

        std::wstring strShort = match.stringMatched.length() > 40 ?
            match.stringMatched.substr(0, 37) + L"..." : match.stringMatched;
        ListView_SetItemText(g_hListView, i, COL_STRING_MATCHED, const_cast<LPWSTR>(strShort.c_str()));

        // Contexte (hex preview)
        std::wstring contextPreview;
        for (size_t j = 0; j < min(match.context.size(), (size_t)16); ++j) {
            wchar_t hex[4];
            wsprintfW(hex, L"%02X ", match.context[j]);
            contextPreview += hex;
        }
        if (match.context.size() > 16) contextPreview += L"...";
        ListView_SetItemText(g_hListView, i, COL_CONTEXT, const_cast<LPWSTR>(contextPreview.c_str()));

        const wchar_t* severityStr = L"INFO";
        switch (match.severity) {
            case SEVERITY_LOW: severityStr = L"LOW"; break;
            case SEVERITY_MEDIUM: severityStr = L"MEDIUM"; break;
            case SEVERITY_HIGH: severityStr = L"HIGH"; break;
            case SEVERITY_CRITICAL: severityStr = L"CRITICAL"; break;
        }
        ListView_SetItemText(g_hListView, i, COL_SEVERITY, const_cast<LPWSTR>(severityStr));
    }

    return 0;
}

// Export CSV
void ExportToCSV() {
    wchar_t szFile[MAX_PATH] = L"yara_matches.csv";

    OPENFILENAMEW ofn = {};
    ofn.lStructSize = sizeof(ofn);
    ofn.hwndOwner = GetParent(g_hListView);
    ofn.lpstrFilter = L"CSV Files (*.csv)\0*.csv\0All Files (*.*)\0*.*\0";
    ofn.lpstrFile = szFile;
    ofn.nMaxFile = MAX_PATH;
    ofn.Flags = OFN_OVERWRITEPROMPT;
    ofn.lpstrDefExt = L"csv";

    if (!GetSaveFileNameW(&ofn)) return;

    std::wofstream file(szFile, std::ios::out | std::ios::binary);
    if (!file) {
        MessageBoxW(GetParent(g_hListView), L"Impossible de créer le fichier",
                    L"Erreur", MB_OK | MB_ICONERROR);
        return;
    }

    // BOM UTF-8
    file.put(0xEF);
    file.put(0xBB);
    file.put(0xBF);

    file.imbue(std::locale(std::locale(), new std::codecvt_utf8<wchar_t>));

    // En-tête
    file << L"PID,ProcessName,RuleName,Offset,StringMatched,ContextHex,Severity\n";

    // Données
    for (const auto& match : g_matches) {
        file << match.pid << L",";
        file << L"\"" << match.processName << L"\",";
        file << L"\"" << match.ruleName << L"\",";
        file << L"0x" << std::hex << match.offset << std::dec << L",";
        file << L"\"" << match.stringMatched << L"\",";

        // Context hex complet
        file << L"\"";
        for (BYTE b : match.context) {
            wchar_t hex[4];
            wsprintfW(hex, L"%02X", b);
            file << hex;
        }
        file << L"\",";

        const wchar_t* severityStr = L"INFO";
        switch (match.severity) {
            case SEVERITY_LOW: severityStr = L"LOW"; break;
            case SEVERITY_MEDIUM: severityStr = L"MEDIUM"; break;
            case SEVERITY_HIGH: severityStr = L"HIGH"; break;
            case SEVERITY_CRITICAL: severityStr = L"CRITICAL"; break;
        }
        file << severityStr << L"\n";
    }

    file.close();

    SetWindowTextW(g_hStatus, L"Export CSV réussi");
    MessageBoxW(GetParent(g_hListView), L"Export réussi", L"Information", MB_OK | MB_ICONINFORMATION);
}

// Procédure fenêtre principale
LRESULT CALLBACK WndProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    switch (msg) {
        case WM_CREATE: {
            g_hFont = CreateFontW(-12, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
                DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_DONTCARE, L"Segoe UI");

            // PID Input
            CreateWindowW(L"STATIC", L"PID Cible:", WS_CHILD | WS_VISIBLE,
                10, 15, 80, 20, hwnd, nullptr, GetModuleHandle(nullptr), nullptr);

            g_hEditPid = CreateWindowExW(
                WS_EX_CLIENTEDGE, L"EDIT", L"",
                WS_CHILD | WS_VISIBLE | ES_NUMBER,
                100, 12, 100, 24,
                hwnd, (HMENU)IDC_EDIT_PID, GetModuleHandle(nullptr), nullptr
            );
            SendMessageW(g_hEditPid, WM_SETFONT, (WPARAM)g_hFont, TRUE);

            g_hListView = CreateWindowExW(
                WS_EX_CLIENTEDGE,
                WC_LISTVIEWW,
                L"",
                WS_CHILD | WS_VISIBLE | LVS_REPORT | LVS_SINGLESEL,
                10, 50, 1360, 450,
                hwnd, (HMENU)IDC_LISTVIEW, GetModuleHandle(nullptr), nullptr
            );

            ListView_SetExtendedListViewStyle(g_hListView,
                LVS_EX_FULLROWSELECT | LVS_EX_GRIDLINES | LVS_EX_DOUBLEBUFFER);

            SendMessageW(g_hListView, WM_SETFONT, (WPARAM)g_hFont, TRUE);

            // Colonnes
            LVCOLUMNW lvc = {};
            lvc.mask = LVCF_TEXT | LVCF_WIDTH;

            lvc.pszText = const_cast<LPWSTR>(L"PID");
            lvc.cx = 80;
            ListView_InsertColumn(g_hListView, COL_PID, &lvc);

            lvc.pszText = const_cast<LPWSTR>(L"ProcessName");
            lvc.cx = 160;
            ListView_InsertColumn(g_hListView, COL_PROCESS_NAME, &lvc);

            lvc.pszText = const_cast<LPWSTR>(L"RuleName");
            lvc.cx = 180;
            ListView_InsertColumn(g_hListView, COL_RULE_NAME, &lvc);

            lvc.pszText = const_cast<LPWSTR>(L"Offset");
            lvc.cx = 120;
            ListView_InsertColumn(g_hListView, COL_OFFSET, &lvc);

            lvc.pszText = const_cast<LPWSTR>(L"StringMatched");
            lvc.cx = 200;
            ListView_InsertColumn(g_hListView, COL_STRING_MATCHED, &lvc);

            lvc.pszText = const_cast<LPWSTR>(L"Contexte");
            lvc.cx = 320;
            ListView_InsertColumn(g_hListView, COL_CONTEXT, &lvc);

            lvc.pszText = const_cast<LPWSTR>(L"Severity");
            lvc.cx = 100;
            ListView_InsertColumn(g_hListView, COL_SEVERITY, &lvc);

            // Boutons
            HWND hBtn = CreateWindowW(
                L"BUTTON", L"Charger Règles",
                WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
                10, 510, 150, 30,
                hwnd, (HMENU)IDC_BTN_LOAD_RULES, GetModuleHandle(nullptr), nullptr
            );
            SendMessageW(hBtn, WM_SETFONT, (WPARAM)g_hFont, TRUE);

            hBtn = CreateWindowW(
                L"BUTTON", L"Sélectionner Processus",
                WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
                170, 510, 180, 30,
                hwnd, (HMENU)IDC_BTN_SELECT_PID, GetModuleHandle(nullptr), nullptr
            );
            SendMessageW(hBtn, WM_SETFONT, (WPARAM)g_hFont, TRUE);

            hBtn = CreateWindowW(
                L"BUTTON", L"Scanner Mémoire",
                WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
                360, 510, 150, 30,
                hwnd, (HMENU)IDC_BTN_SCAN, GetModuleHandle(nullptr), nullptr
            );
            SendMessageW(hBtn, WM_SETFONT, (WPARAM)g_hFont, TRUE);

            hBtn = CreateWindowW(
                L"BUTTON", L"Dump Région Match",
                WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
                520, 510, 160, 30,
                hwnd, (HMENU)IDC_BTN_DUMP, GetModuleHandle(nullptr), nullptr
            );
            SendMessageW(hBtn, WM_SETFONT, (WPARAM)g_hFont, TRUE);

            hBtn = CreateWindowW(
                L"BUTTON", L"Exporter",
                WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
                690, 510, 120, 30,
                hwnd, (HMENU)IDC_BTN_EXPORT, GetModuleHandle(nullptr), nullptr
            );
            SendMessageW(hBtn, WM_SETFONT, (WPARAM)g_hFont, TRUE);

            g_hStatus = CreateWindowExW(
                0, L"STATIC", L"Prêt - Chargez d'abord des règles YARA",
                WS_CHILD | WS_VISIBLE | SS_LEFT,
                10, 550, 1360, 20,
                hwnd, (HMENU)IDC_STATUS, GetModuleHandle(nullptr), nullptr
            );
            SendMessageW(g_hStatus, WM_SETFONT, (WPARAM)g_hFont, TRUE);

            return 0;
        }

        case WM_COMMAND: {
            switch (LOWORD(wParam)) {
                case IDC_BTN_LOAD_RULES: {
                    wchar_t szFile[MAX_PATH] = L"";
                    OPENFILENAMEW ofn = {};
                    ofn.lStructSize = sizeof(ofn);
                    ofn.hwndOwner = hwnd;
                    ofn.lpstrFilter = L"YARA Rules (*.yar;*.yara)\0*.yar;*.yara\0All Files (*.*)\0*.*\0";
                    ofn.lpstrFile = szFile;
                    ofn.nMaxFile = MAX_PATH;
                    ofn.Flags = OFN_FILEMUSTEXIST;

                    if (GetOpenFileNameW(&ofn)) {
                        if (LoadSimpleYaraRules(szFile)) {
                            wchar_t status[256];
                            wsprintfW(status, L"Chargé: %zu règle(s) YARA", g_rules.size());
                            SetWindowTextW(g_hStatus, status);
                        } else {
                            SetWindowTextW(g_hStatus, L"Erreur: Impossible de charger les règles");
                        }
                    }
                    break;
                }

                case IDC_BTN_SELECT_PID: {
                    wchar_t pidText[32];
                    GetWindowTextW(g_hEditPid, pidText, 32);
                    g_targetPid = wcstoul(pidText, nullptr, 10);

                    if (g_targetPid > 0) {
                        wchar_t status[256];
                        wsprintfW(status, L"PID cible: %lu - Prêt à scanner", g_targetPid);
                        SetWindowTextW(g_hStatus, status);
                    } else {
                        SetWindowTextW(g_hStatus, L"Erreur: PID invalide");
                    }
                    break;
                }

                case IDC_BTN_SCAN:
                    CreateThread(nullptr, 0, ScanThread, nullptr, 0, nullptr);
                    break;

                case IDC_BTN_DUMP:
                    MessageBoxW(hwnd,
                        L"Fonctionnalité future: Dump région mémoire sélectionnée\n"
                        L"(Utiliser Process Hacker ou similar pour dump complet)",
                        L"Information", MB_OK | MB_ICONINFORMATION);
                    break;

                case IDC_BTN_EXPORT:
                    ExportToCSV();
                    break;
            }
            return 0;
        }

        case WM_DESTROY:
            if (g_hFont) DeleteObject(g_hFont);
            PostQuitMessage(0);
            return 0;
    }

    return DefWindowProcW(hwnd, msg, wParam, lParam);
}

// Point d'entrée
int WINAPI wWinMain(HINSTANCE hInstance, HINSTANCE, LPWSTR, int nCmdShow) {
    INITCOMMONCONTROLSEX icc = {};
    icc.dwSize = sizeof(icc);
    icc.dwICC = ICC_LISTVIEW_CLASSES;
    InitCommonControlsEx(&icc);

    WNDCLASSEXW wc = {};
    wc.cbSize = sizeof(wc);
    wc.lpfnWndProc = WndProc;
    wc.hInstance = hInstance;
    wc.hCursor = LoadCursor(nullptr, IDC_ARROW);
    wc.hbrBackground = (HBRUSH)(COLOR_WINDOW + 1);
    wc.lpszClassName = L"YaraMemoryScannerClass";
    wc.hIcon = LoadIcon(nullptr, IDI_APPLICATION);
    wc.hIconSm = LoadIcon(nullptr, IDI_APPLICATION);

    if (!RegisterClassExW(&wc)) {
        MessageBoxW(nullptr, L"Échec RegisterClassExW", L"Erreur", MB_ICONERROR);
        return 1;
    }

    HWND hwnd = CreateWindowExW(
        0,
        wc.lpszClassName,
        L"YARA Memory Scanner - WinToolsSuite v3.0",
        WS_OVERLAPPEDWINDOW,
        CW_USEDEFAULT, CW_USEDEFAULT, 1400, 640,
        nullptr, nullptr, hInstance, nullptr
    );

    if (!hwnd) {
        MessageBoxW(nullptr, L"Échec CreateWindowExW", L"Erreur", MB_ICONERROR);
        return 1;
    }

    ShowWindow(hwnd, nCmdShow);
    UpdateWindow(hwnd);

    MSG msg;
    while (GetMessageW(&msg, nullptr, 0, 0)) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }

    return static_cast<int>(msg.wParam);
}
