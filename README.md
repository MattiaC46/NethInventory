# NetInventory

Scanner di rete con dashboard web e inventario dei dispositivi. Trova tutto quello che è collegato alle tue reti, riconosce produttore, modello, seriale e sistema operativo, e tiene uno storico di cosa compare, sparisce o cambia IP.

È un unico file Python, senza librerie da installare: lo scarichi, lo avvii e si apre la dashboard nel browser.

<!-- Aggiungi uno screenshot della dashboard in docs/screenshot.png -->
![Dashboard di NetInventory](Screenshot 2026-11-27 095738.png)

## Funzionalità

- **Scansione veloce** della rete con ping, porte TCP comuni e tabella ARP. Una /24 tipica si scansiona in meno di un minuto.
- **Inventario persistente** in SQLite: a ogni dispositivo puoi dare nome, tipo, posizione e note, che restano anche se cambia IP. Il riconoscimento avviene tramite MAC.
- **Più reti separate**, ognuna con il suo inventario, la sua mappa e il suo storico. Utile per chi gestisce reti di sedi o clienti diversi.
- **Dettagli automatici senza credenziali**: titolo e certificato delle pagine web, banner SSH, nome del PC dal certificato del Desktop remoto, NetBIOS, UPnP, Bonjour/mDNS e TTL.
- **SNMP**: descrizione, posizione, firmware, modello e seriale degli apparati. Per le stampanti anche contatore pagine e livello di toner e tamburo.
- **Mappa degli indirizzi**: un quadratino per ogni IP della subnet, colorato per stato, per vedere a colpo d'occhio cosa è occupato e cosa è libero.
- **Storico delle variazioni**: nuovi dispositivi, dispositivi andati offline o tornati online, cambi di IP.
- **Sezione Nmap** (opzionale) con tutte le opzioni principali selezionabili da interfaccia, output in tempo reale, storico e importazione dei risultati nell'inventario.
- **Esportazione CSV** di una rete o di tutte, pronta per Excel.
- **Scansioni pianificate** a intervalli regolari.
- Tema chiaro e scuro automatico, interfaccia in italiano.

## Requisiti

- Python 3.8 o superiore
- Windows, Linux o macOS
- Nmap, solo se vuoi usare la sezione Nmap

## Avvio rapido

### Windows

1. Scarica `netinventory.py` e `avvia_netinventory.bat` nella stessa cartella.
2. Fai doppio clic su `avvia_netinventory.bat`.
3. Si apre il browser su `http://127.0.0.1:8765`. Clicca **Scansiona questa rete**.

Se Windows chiede di consentire Python nel firewall, autorizzalo almeno sulle reti private.

### Linux e macOS

```bash
python3 netinventory.py
```

Al primo avvio la rete locale viene rilevata e aggiunta automaticamente.

## Opzioni da riga di comando

| Opzione | Descrizione | Predefinito |
|---|---|---|
| `--subnet 192.168.1.0/24` | Aggiunge una rete all'elenco. Si può ripetere più volte. Le reti restano salvate. | rete locale rilevata |
| `--port 8765` | Porta della dashboard | `8765` |
| `--host 127.0.0.1` | Indirizzo di ascolto della dashboard | `127.0.0.1` |
| `--interval 30` | Scansiona tutte le reti ogni N minuti. `0` disattiva. | `0` |
| `--no-browser` | Non apre il browser all'avvio | |

Esempi:

```bash
# Due reti, scansione automatica ogni 30 minuti
python netinventory.py --subnet 192.168.1.0/24 --subnet 192.168.20.0/24 --interval 30

# Dashboard raggiungibile da altri PC della rete
python netinventory.py --host 0.0.0.0
```

> **Attenzione:** con `--host 0.0.0.0` la dashboard è accessibile a chiunque raggiunga il PC e non ha password. In questa modalità la sezione Nmap viene disattivata automaticamente.

## Come funziona la scansione

Ogni scansione di una rete passa per due fasi.

**1. Ricerca dei dispositivi.** Per ogni indirizzo della subnet viene eseguito un ping e vengono provate in parallelo le porte TCP più comuni (FTP, SSH, Telnet, SMTP, DNS, HTTP/HTTPS e varianti, RPC, NetBIOS, SMB, LPD, RTSP, IPP, MSSQL, MySQL, RDP, VNC, JetDirect). Gli host che bloccano il ping vengono individuati comunque se hanno almeno una porta aperta. Al termine viene letta la tabella ARP per ricavare i MAC.

**2. Raccolta dettagli.** Ogni host trovato viene interrogato in parallelo con le sonde descritte sotto, e da tutte le informazioni raccolte vengono ricavati nome, modello, seriale, sistema operativo e tipo di dispositivo.

### Da dove arrivano i dettagli

| Fonte | Cosa fornisce | Note |
|---|---|---|
| DNS inverso | Nome host | |
| NetBIOS | Nome, dominio o gruppo di lavoro, MAC | Funziona anche su reti remote |
| HTTP/HTTPS | Titolo della pagina, header Server, nome e organizzazione del certificato | Spesso rivela il modello di stampanti, NAS e router |
| SSH | Versione e distribuzione Linux | |
| RDP | Nome completo del PC Windows | Dal certificato del Desktop remoto |
| UPnP/SSDP | Nome, produttore, modello, seriale | Solo sulla rete locale |
| Bonjour/mDNS | Nome, modello, servizi offerti | Solo sulla rete locale |
| SNMP v2c/v1 | Nome, descrizione, posizione, contatto, uptime, firmware, modello, seriale | Serve la community |
| SNMP stampanti | Contatore pagine, livello di toner, tamburo e altri materiali | |
| TTL del ping | Indicazione del sistema operativo | Usato solo se non c'è altro |
| Database IEEE OUI | Produttore della scheda di rete | Scaricato al primo avvio |

### Community SNMP

Ogni rete ha la sua community SNMP, modificabile dalla dashboard sotto il titolo della rete. Il valore predefinito è `public`. Lasciando il campo vuoto SNMP viene disattivato per quella rete.

### Reti locali e reti remote

Sulla rete a cui è collegato il PC, NetInventory legge i MAC dalla tabella ARP e usa UPnP e Bonjour. Sulle reti raggiunte tramite router o VPN queste informazioni non sono disponibili. In quel caso i dispositivi vengono identificati per IP, o tramite il MAC annunciato da NetBIOS per i PC Windows e i server Samba. La dashboard segnala quando una rete è remota.

## Sezione Nmap

La sezione Nmap si trova nella colonna a sinistra, sotto **Strumenti**, oppure dal pulsante **Analizza con Nmap** nel pannello di un dispositivo.

### Installazione di Nmap

NetInventory non installa Nmap: va installato a parte.

- **Windows:** scaricalo da [nmap.org](https://nmap.org/download.html) oppure da Prompt dei comandi lancia `winget install Insecure.Nmap`. Durante l'installazione accetta anche Npcap.
- **Debian/Ubuntu:** `sudo apt install nmap`
- **macOS:** `brew install nmap`

Dopo l'installazione premi **Verifica di nuovo** nella sezione Nmap: non serve riavviare il programma.

### Opzioni disponibili

| Gruppo | Opzioni |
|---|---|
| Tipo di scansione | `-sT`, `-sS`, `-sU`, `-sS -sU`, `-sn` |
| Porte | predefinite, `-F`, `--top-ports N`, `-p-`, `-p` con elenco personalizzato (anche `T:80,U:161`) |
| Rilevamento | `-Pn`, `-sV` con `--version-intensity`, `-O`, `-sC`, `--traceroute` |
| Script NSE | categorie `default`, `safe`, `discovery`, `version`, `auth`, `broadcast`, `vuln`, più script per nome |
| Velocità e output | `-T0` … `-T5`, `-n`, `--open`, `--reason` |

Ci sono anche cinque preset pronti: **Veloce**, **Servizi e versioni**, **Completo**, **UDP comuni** e **Solo host attivi**. Il comando completo viene mostrato in anteprima prima dell'avvio.

### Risultati

- La scheda **Output** mostra l'output di Nmap in tempo reale, con la percentuale di avanzamento. La scansione si può interrompere in qualsiasi momento.
- La scheda **Risultati** mostra ogni host con nome, MAC, sistema operativo e tabella delle porte. L'output degli script NSE si apre con un clic.
- **Importa nell'inventario** copia porte aperte, versioni dei servizi e sistema operativo nei dispositivi corrispondenti. Gli host non ancora presenti vengono aggiunti, se appartengono a una delle reti salvate.
- Lo **storico** conserva tutte le scansioni con le loro opzioni, che si possono ricaricare con un clic.

### Privilegi

Le scansioni SYN (`-sS`) e UDP (`-sU`), il rilevamento del sistema operativo (`-O`) e il traceroute richiedono privilegi elevati.

- **Windows:** servono Npcap e, se è stato installato in modalità "solo amministratori", l'avvio di NetInventory come amministratore (tasto destro sul `.bat`, **Esegui come amministratore**).
- **Linux e macOS:** avvia con `sudo python3 netinventory.py`.

La scansione con connessione TCP completa (`-sT`) funziona sempre, anche senza privilegi. La dashboard avvisa prima dell'avvio se le opzioni scelte richiedono privilegi che il programma non ha.

### Sicurezza

Il comando Nmap viene costruito solo dalle opzioni previste dall'interfaccia. Target, porte e nomi degli script vengono validati, e nessun testo libero viene passato alla shell o a Nmap.

## File creati

Tutti i file vengono creati nella stessa cartella di `netinventory.py`.

| File | Contenuto |
|---|---|
| `netinventory.db` | Database SQLite con reti, dispositivi, storico delle variazioni e scansioni Nmap |
| `oui.csv` | Database dei produttori delle schede di rete, scaricato dall'IEEE al primo avvio |

Per fare un backup dell'inventario basta copiare `netinventory.db`. Per ripartire da zero, cancellalo.

## Domande frequenti

**Un telefono compare più volte come dispositivo nuovo.**
Molti smartphone usano un MAC casuale diverso per ogni rete o che cambia nel tempo. NetInventory li segnala come "(MAC casuale/privato)" nel campo produttore.

**Il produttore resta vuoto.**
Il database OUI viene scaricato al primo avvio. Se il PC non ha accesso a internet, scarica manualmente `oui.csv` da [standards-oui.ieee.org](https://standards-oui.ieee.org/oui/oui.csv) e mettilo nella cartella del programma.

**Un dispositivo acceso non viene trovato.**
Alcuni dispositivi bloccano il ping e non hanno nessuna delle porte comuni aperte. Prova la sezione Nmap con l'opzione **Salta il ping** (`-Pn`).

**Lo stesso dispositivo compare in due reti.**
È voluto: ogni rete ha il suo inventario, così le reti non si mescolano. Un portatile che si sposta tra due sedi compare in entrambe.

## Uso responsabile

Scansiona solo reti di tua proprietà o per cui hai un'autorizzazione esplicita. In particolare le scansioni Nmap approfondite e gli script della categoria `vuln` possono essere rilevate dai sistemi di sicurezza e, su reti altrui, possono avere conseguenze legali.

## Contribuire

Segnalazioni e pull request sono benvenute. Se un dispositivo viene riconosciuto in modo sbagliato, apri una issue indicando cosa mostra il pannello dettagli del dispositivo (puoi oscurare IP, MAC e seriali).

## Licenza

<!-- Scegli una licenza, per esempio MIT, e aggiungi il file LICENSE al repository. -->
Da definire.
