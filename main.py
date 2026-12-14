"""
main.py - programma funzionante
=========================================

Uso:
    python main.py                      -> apre l'interfaccia grafica
    python main.py file1.txt file2.txt  -> analisi da riga di comando
    python main.py samples/*.txt --csv risultati.csv

Opzioni per modificare i parametri da shell senza modificare il codice: (spiegati in tesi)
    --center 3.5      entropia a cui la probabilita' vale 0.5
    --steepness 3.0   ripidita' della curva
    --full-len 24     lunghezza oltre la quale la stima e' considerata affidabile
    --flag 0.5        soglia di probabilita' per segnalare una query
"""

import argparse

from analyzer import (Config, analyze_file, export_csv, format_comparison,
                      format_report)


def main():
    parser = argparse.ArgumentParser(
        description="Rilevazione di DNS tunneling tramite analisi entropica")
    parser.add_argument("files", nargs="*",
                        help="file .txt da analizzare (senza: apre la GUI)")
    parser.add_argument("--csv", help="salva il dettaglio delle query in un CSV")
    parser.add_argument("--center", type=float)
    parser.add_argument("--steepness", type=float)
    parser.add_argument("--full-len", type=int)
    parser.add_argument("--flag", type=float)
    args = parser.parse_args()

    # Parametri: valori di default di Config, sovrascritti dalle opzioni
    cfg = Config()
    if args.center is not None:
        cfg.center = args.center
    if args.steepness is not None:
        cfg.steepness = args.steepness
    if args.full_len is not None:
        cfg.full_confidence_len = args.full_len
    if args.flag is not None:
        cfg.prob_flag = args.flag

    # Nessun file indicato -> interfaccia grafica
    if not args.files:
        from gui import run_gui  # import qui: serve tkinter solo per la GUI
        run_gui(cfg)
        return

    # Modalita' console
    all_stats = []
    for path in args.files:
        stats = analyze_file(path, cfg)
        all_stats.append(stats)
        print(format_report(stats))
        print("\n" + "=" * 70 + "\n")
    if len(all_stats) > 1:
        print(format_comparison(all_stats))
    if args.csv:
        export_csv(all_stats, args.csv)
        print(f"\nDettaglio salvato in {args.csv}")


if __name__ == "__main__":
    main()
