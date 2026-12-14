"""
analyzer.py - Analisi
==============================================================

Modulo che contiene le elaborazioni del programma:

1. Lettura del file TXT (Input richiesto per semplicità una query DNS per riga);
2. Separazione di ogni query in  [parte variabile] + [dominio registrato];
3. Calcolo dell'entropia di Shannon sulla sola parte variabile;
4. Standardizzazione e conversione dell'entropia in probabilita' compresa tra 0 e 1;
5. Redazione statistiche e restituzione giudizio sul file.


Parametri modificabili presenti nella classe `Config`.
"""

import csv
import math
import os
from collections import Counter
from dataclasses import dataclass, field


#####################
# 1. CONFIGURAZIONE #
####################
@dataclass
class Config:

    # Parametri necessari a trasformare valore di entropia in probabilità
    # La probabilita' per ogni query e' una funzione logistica (curva a "S")
    # dell'entropia H:
    #       p_base = 1 / (1 + exp(-steepness * (H - center)))
    # - center    : valore di entropia (bit/carattere) a cui p_base = 0.5
    # - steepness : quanto e' ripida la curva (piu' alto = passaggio piu' netto)
    center: float = 3.5
    steepness: float = 3.0

    # Parametro di correzione in caso di stringhe corte
    full_confidence_len: int = 24

    # Soglia per definire una query compromessa
    # Una query e' "probabilmente compromessa" se probabilita' >= prob_flag.
    prob_flag: float = 0.5

    # Giudizio
    # Coppie (percentuale minima di query sospette sul totale, messaggio).
    # Vanno elencate dalla soglia piu' alta alla piu' bassa.
    verdict_levels: list = field(default_factory=lambda: [
        (15.0, "PRESENZA MOLTO PROBABILE DI DNS TUNNELING"),
        (5.0, "PRESENZA PROBABILE DI DNS TUNNELING"),
        (1.0, "PRESENZA POSSIBILE DI DNS TUNNELING"),
        (0.0, "NESSUNA EVIDENZA SIGNIFICATIVA DI DNS TUNNELING"),
    ])

    # Se False i punti che separano le label NON vengono contati come
    # caratteri nel calcolo dell'entropia (sono separatori, non dati).
    include_dots_in_entropy: bool = False

    # Quanti domini mostrare nella classifica "domini piu' sospetti".
    top_domains: int = 5


########################################################
# 2. SEPARAZIONE  parte variabile / dominio registrato #
#######################################################
# Separazione tra dominio registrato e parte variabile, si utilizza la libreria
# opzionale tldextract per il riconoscimento di suffissi
# Se e' installata la libreria opzionale `tldextract` si usa; altrimenti
# si predispone un elenco ridotto di suffissi (co.uk, com.au, ...).
MULTI_PART_SUFFIXES = {
    "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk", "ltd.uk", "plc.uk",
    "com.au", "net.au", "org.au", "edu.au", "gov.au",
    "co.nz", "org.nz", "co.jp", "ne.jp", "or.jp", "ac.jp",
    "com.br", "net.br", "org.br", "com.ar", "com.mx", "com.co",
    "com.cn", "net.cn", "org.cn", "com.hk", "com.tw", "com.sg", "com.my",
    "co.in", "net.in", "org.in", "co.kr", "or.kr", "co.za", "com.tr",
    "gov.it", "edu.it", "com.ua", "com.pl", "com.es", "com.pt", "com.ru", "co.il", "com.sa",
}

try:  # libreria opzionale: pip install tldextract
    import tldextract
    # suffix_list_urls=() => usa solo l'elenco incluso, senza scaricare nulla
    _TLD_EXTRACT = tldextract.TLDExtract(suffix_list_urls=())
except Exception:  # libreria assente o non utilizzabile
    _TLD_EXTRACT = None


def split_query(name):
    """
    Divide un nome di dominio in (parte_variabile, dominio_registrato).
    """
    # Utilizzo tldextract
    if _TLD_EXTRACT is not None:
        try:
            ext = _TLD_EXTRACT(name)
            if ext.registered_domain:
                return ext.subdomain, ext.registered_domain
        except Exception:
            pass  # in caso di malfunzionamenti utilizzo elenco manuale

    # split manuale da lista di suffissi nota
    labels = name.split(".")
    if len(labels) < 2:
        return "", name
    suffix_len = 2 if ".".join(labels[-2:]) in MULTI_PART_SUFFIXES else 1
    reg_len = suffix_len + 1
    if len(labels) <= reg_len:
        return "", name
    return ".".join(labels[:-reg_len]), ".".join(labels[-reg_len:])


#######################
# 3. LETTURA DEL FILE #
######################
def parse_line(line):
    """
    Estrae il nome di dominio da una riga del file.
	 e ritorna None per righe vuote o commenti (che iniziano con '#').
    """
    line = line.strip()
    if not line or line.startswith("#"):
        return None
    token = line.split()[0].strip('",;\'').rstrip(".").lower()
    return token or None


##################################
# 4. CALCOLO ENTROPIA DI SHANNON #
#################################
def shannon_entropy(text):
    """
    Entropia di Shannon della stringa, in bit per carattere:

            H = - somma_i  p_i * log2(p_i)

    dove p_i = (numero di volte che il carattere i compare) / (totale caratteri).
    massimo teorico = log2(min(lunghezza, numero di simboli possibili)).
    """
    if not text:
        return 0.0
    n = len(text)
    counts = Counter(text)  # frequenza assoluta di ogni carattere
    h = 0.0
    for c in counts.values():
        p = c / n
        h -= p * math.log2(p)
    return h


def tunneling_probability(entropy, length, cfg):
    """
    Converte (entropia, lunghezza) in una probabilita' 0-1 di tunneling.
	 I valori cambiano base alla scelta dei parametri steepness e center,
	 spiegato il loro significato e scelta nella tesi
    """
    base = 1.0 / (1.0 + math.exp(-cfg.steepness * (entropy - cfg.center)))
    weight = min(1.0, length / cfg.full_confidence_len)
    return base * weight


################
# 5. RISULTATI #
###############
@dataclass
class QueryResult:
    """Risultato dell'analisi di una singola query."""
    query: str          # nome completo analizzato
    registered: str     # dominio registrato (escluso dal calcolo)
    prefix: str         # parte variabile analizzata
    length: int         # caratteri analizzati
    entropy: float      # entropia di Shannon (bit/carattere)
    probability: float  # indice 0-1 di probabilita' di tunneling
    suspicious: bool    # True se probability >= cfg.prob_flag


@dataclass
class FileStats:
    """Statistiche complessive di un file."""
    filename: str
    total: int = 0              # query valide lette
    skipped: int = 0            # righe vuote / commenti ignorati
    no_prefix: int = 0          # query senza sottodominio (es. google.com)
    suspicious: int = 0         # query probabilmente compromesse
    percent: float = 0.0        # suspicious / total * 100
    mean_entropy: float = 0.0   # media sulle query CON sottodominio
    max_entropy: float = 0.0	  # valore massimo entropia calcolata
    mean_probability: float = 0.0   # media sulle query sospette
    verdict: str = ""
    top_domains: list = field(default_factory=list)  # [(dominio, n_sospette)]
    results: list = field(default_factory=list)      # lista di QueryResult


def analyze_query(name, cfg):
    """Analizza una singola query e restituisce un QueryResult."""
    prefix, registered = split_query(name)

    # Se non c'e' sottodominio non c'e' nulla in cui nascondere dati:
    # entropia 0 e query considerata non sospetta.
    if not prefix:
        return QueryResult(name, registered, "", 0, 0.0, 0.0, False)

    # Stringa su cui calcolare l'entropia: la parte prima del dominio
    # registrato. Di solito si tolgono i punti perche' sono separatori.
    text = prefix if cfg.include_dots_in_entropy else prefix.replace(".", "")
    h = shannon_entropy(text)
    p = tunneling_probability(h, len(text), cfg)
    return QueryResult(name, registered, prefix, len(text), h, p,
                       p >= cfg.prob_flag)


def verdict_for(percent, cfg):
    """Sceglie il messaggio finale in base alla percentuale di query sospette."""
    for min_pct, message in cfg.verdict_levels:
        if percent >= min_pct:
            return message
    return cfg.verdict_levels[-1][1]


def analyze_file(path, cfg=None):
    """
    Legge il file `path` e restituisce un oggetto FileStats completo.
    Il file viene letto riga per riga (non tutto in memoria insieme).
    """
    cfg = cfg or Config()
    stats = FileStats(filename=os.path.basename(path))
    entropy_sum = 0.0
    n_with_prefix = 0
    prob_sum = 0.0
    domain_counter = Counter()  # sospette per dominio registrato

    with open(path, "r", encoding="utf-8", errors="replace") as f:
        for line in f:
            name = parse_line(line)
            if name is None:
                stats.skipped += 1
                continue

            res = analyze_query(name, cfg)
            stats.results.append(res)
            stats.total += 1

            if not res.prefix:
                stats.no_prefix += 1
                continue

            n_with_prefix += 1
            entropy_sum += res.entropy
            stats.max_entropy = max(stats.max_entropy, res.entropy)
            if res.suspicious:
                stats.suspicious += 1
                prob_sum += res.probability
                domain_counter[res.registered] += 1

    # Calcolo delle statistiche finali
    if stats.total:
        stats.percent = stats.suspicious / stats.total * 100.0
    if n_with_prefix:
        stats.mean_entropy = entropy_sum / n_with_prefix
    if stats.suspicious:
        stats.mean_probability = prob_sum / stats.suspicious
    stats.top_domains = domain_counter.most_common(cfg.top_domains)
    stats.verdict = verdict_for(stats.percent, cfg)
    return stats


#######################################
# 6. TESTO DEL REPORT ED ESPORTAZIONE #
######################################
def format_report(stats):
    """Costruisce il testo mostrato nella finestra finale o in console."""
    lines = [
        f"File analizzato            : {stats.filename}",
        f"Record (query) totali      : {stats.total}",
        f"Query senza sottodominio   : {stats.no_prefix}",
        f"Query probabilmente        : {stats.suspicious}"
        f"  ({stats.percent:.2f}% del totale)",
        " compromesse",
        f"Entropia media (sottodom.) : {stats.mean_entropy:.3f} bit/car.",
        f"Entropia massima           : {stats.max_entropy:.3f} bit/car.",
        f"Probabilita' media sospette: {stats.mean_probability:.2f}",
        "",
        f"RISULTATO: {stats.verdict}",
    ]
    if stats.top_domains:
        lines.append("")
        lines.append("Domini con piu' query sospette:")
        for domain, n in stats.top_domains:
            lines.append(f"   {n:>7}  {domain}")
    return "\n".join(lines)


def format_comparison(all_stats):
    """Tabella riassuntiva per confrontare piu' file."""
    header = (f"{'File':<32}{'Totale':>9}{'Sospette':>10}{'%':>8}"
              f"{'H media':>9}{'H max':>8}")
    rows = [header, "-" * len(header)]
    for s in all_stats:
        name = s.filename if len(s.filename) <= 31 else s.filename[:28] + "..."
        rows.append(f"{name:<32}{s.total:>9}{s.suspicious:>10}"
                    f"{s.percent:>8.2f}{s.mean_entropy:>9.3f}"
                    f"{s.max_entropy:>8.3f}")
    return "\n".join(rows)


def export_csv(all_stats, out_path):
    """
    Salva il dettaglio di ogni query in un CSV (una riga per query)..
    """
    with open(out_path, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f, delimiter=";")
        w.writerow(["file", "query", "dominio_registrato", "parte_variabile",
                    "lunghezza", "entropia", "probabilita", "sospetta"])
        for s in all_stats:
            for r in s.results:
                w.writerow([s.filename, r.query, r.registered, r.prefix,
                            r.length, f"{r.entropy:.4f}",
                            f"{r.probability:.4f}", int(r.suspicious)])
