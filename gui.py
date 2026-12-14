"""
gui.py - Interfaccia grafica (tkinter)
======================================

Step funzionamento
  1. finestra principale con il pulsante "Seleziona file e analizza";
  2. si scelgono uno o piu' file .txt;
  3. al termine si apre una finestra con le statistiche di ogni file e,
     se ne sono stati scelti piu' di uno, la tabella di confronto;
  4. dalla finestra dei risultati si puo' esportare il dettaglio in CSV.
"""

import tkinter as tk
from tkinter import filedialog, messagebox, scrolledtext, ttk

from analyzer import (Config, analyze_file, export_csv, format_comparison,
                      format_report)


class App:
    def __init__(self, root, cfg=None):
        self.root = root
        self.cfg = cfg or Config()  # parametri di analisi presenti su main.py

        root.title("Rilevazione DNS tunneling tramite analisi entropica")
        root.geometry("460x190")
        root.resizable(False, False)

        ttk.Label(
            root, wraplength=420, justify="center",
            text=("Seleziona uno o piu' file .txt con una query DNS per riga.\n"
                  "Verra' calcolata l'entropia di Shannon della parte di query "
                  "che precede il dominio registrato."),
        ).pack(padx=20, pady=(20, 10))

        ttk.Button(root, text="Seleziona file e analizza",
                   command=self.choose_and_analyze).pack(pady=5)

        self.status = ttk.Label(root, text="In attesa di un file...")
        self.status.pack(pady=10)

    # ------------------------------------------------------------------
    def choose_and_analyze(self):
        """Apre la selezione file, analizza ciascun file e mostra i risultati."""
        paths = filedialog.askopenfilenames(
            title="Seleziona i file da analizzare",
            filetypes=[("File di testo", "*.txt"), ("Tutti i file", "*.*")],
        )
        if not paths:
            return  # l'utente ha annullato

        all_stats = []
        self.root.config(cursor="watch")
        try:
            for i, path in enumerate(paths, start=1):
                self.status.config(text=f"Analisi {i}/{len(paths)}: {path}")
                self.root.update_idletasks()  # aggiorna la scritta
                all_stats.append(analyze_file(path, self.cfg))
        except Exception as exc:  # file con problemi
            messagebox.showerror("Errore", f"Impossibile analizzare il file:\n{exc}")
            return
        finally:
            self.root.config(cursor="")
            self.status.config(text="Analisi completata.")

        self.show_results(all_stats)

    # ------------------------------------------------------------------
    def show_results(self, all_stats):
        """Finestra finale con le statistiche richieste."""
        win = tk.Toplevel(self.root)
        win.title("Risultati dell'analisi")
        win.geometry("760x560")

        # Testo del report: un blocco per ogni file
        blocks = [format_report(s) for s in all_stats]
        text = ("\n\n" + "=" * 70 + "\n\n").join(blocks)
        if len(all_stats) > 1:
            text += "\n\n" + "=" * 70 + "\n\nCONFRONTO\n\n"
            text += format_comparison(all_stats)

        box = scrolledtext.ScrolledText(win, font=("Courier New", 10),
                                        wrap="none")
        box.insert("1.0", text)
        box.config(state="disabled")  # sola lettura
        box.pack(fill="both", expand=True, padx=8, pady=8)

        buttons = ttk.Frame(win)
        buttons.pack(pady=(0, 8))
        ttk.Button(buttons, text="Esporta dettaglio in CSV",
                   command=lambda: self.save_csv(all_stats)).pack(side="left", padx=5)
        ttk.Button(buttons, text="Chiudi", command=win.destroy).pack(side="left", padx=5)

    def save_csv(self, all_stats):
        out = filedialog.asksaveasfilename(
            defaultextension=".csv", filetypes=[("CSV", "*.csv")],
            title="Salva il dettaglio delle query")
        if out:
            export_csv(all_stats, out)
            messagebox.showinfo("Esportazione", f"File salvato:\n{out}")


def run_gui(cfg=None):
    root = tk.Tk()
    App(root, cfg)
    root.mainloop()
