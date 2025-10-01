#!/data/data/com.termux/files/usr/bin/bash
# vulnscan.sh - Scanner kerentanan (Termux)
# Versi: termasuk submenu SQLi interaktif (sqlmap)
# Safety: pastikan kamu pemilik/izin eksplisit sebelum menjalankan.

set -o errtrace
set -u

clear
echo "==============================================="
echo " SCANNER KERENTANAN WEB - TERMUX EDITION "
echo "==============================================="
read -p "Masukkan URL target (contoh: https://example.com): " target_raw

# normalize target (no trailing slash for certain uses)
target="${target_raw%/}"
host=$(echo "$target" | sed -E 's~https?://~~; s~/.*~~')

out_main="hasil_scan.txt"
out_dir_ffuf="hasil_dir_ffuf.csv"
out_dir_gob="hasil_dir_gobuster.txt"
out_dir_fallback="hasil_dir_fallback.txt"

echo "Hasil utama akan disimpan di: $out_main"
echo "===================================================" > "$out_main"
echo "[info] target: $target" | tee -a "$out_main"

# small progress visual
progress() {
  echo -n "["
  for i in $(seq 1 30); do printf "█"; sleep 0.01; done
  echo "]"
}

# helper: check command
has_cmd() {
  command -v "$1" >/dev/null 2>&1
}

# detect available dir discovery tools
if has_cmd ffuf; then
  echo "[detect] ffuf tersedia: $(command -v ffuf)" | tee -a "$out_main"
  DIR_TOOL="ffuf"
elif has_cmd gobuster; then
  echo "[detect] ffuf tidak ada, gobuster tersedia: $(command -v gobuster)" | tee -a "$out_main"
  DIR_TOOL="gobuster"
else
  echo "[detect] ffuf/gobuster tidak ditemukan, akan gunakan curl fallback" | tee -a "$out_main"
  DIR_TOOL="fallback"
fi

menu() {
  echo ""
  echo "Pilih opsi scan:"
  echo "1) Scan Port & Service (nmap)"
  echo "2) Cari Direktori Tersembunyi (ffuf/gobuster/fallback)"
  echo "3) Cek SQL Injection (sqlmap) - INTERAKTIF"
  echo "4) Cek XSS (XSStrike)"
  echo "5) SEMUA SCAN"
  echo "0) Keluar"
  echo ""
}

scan_port() {
  echo "[1] Scan port & service (nmap)" | tee -a "$out_main"
  progress
  if ! has_cmd nmap; then
    echo "[!] nmap tidak ditemukan. Install: pkg install nmap" | tee -a "$out_main"
    return
  fi
  echo "[nmap] scanning host: $host" | tee -a "$out_main"
  nmap -sV "$host" | tee -a "$out_main"
  echo "" | tee -a "$out_main"
}

scan_dir() {
  echo "[2] Directory discovery ($DIR_TOOL)" | tee -a "$out_main"
  progress
  # ensure SecLists small or suggest cloning
  if [ ! -d "$HOME/SecLists" ]; then
    echo "[note] SecLists not found in $HOME/SecLists. You can clone it for bigger lists:" | tee -a "$out_main"
    echo "       git clone https://github.com/danielmiessler/SecLists.git \$HOME/SecLists" | tee -a "$out_main"
  fi

  if [ "$DIR_TOOL" = "ffuf" ]; then
    WORDLIST="$HOME/SecLists/Discovery/Web-Content/common.txt"
    if [ ! -f "$WORDLIST" ]; then
      printf "admin\nlogin\nuploads\nbackup\nbackup.zip\nconfig\ntest\n" > /tmp/ffuf_small.txt
      WORDLIST="/tmp/ffuf_small.txt"
    fi
    echo "[ffuf] using wordlist: $WORDLIST" | tee -a "$out_main"
    ffuf -u "${target}/FUZZ" -w "$WORDLIST" -mc 200,301,302,403 -t 25 -o "$out_dir_ffuf" -of csv 2>/dev/null || true
    if [ -s "$out_dir_ffuf" ]; then
      echo "[+] ffuf results saved to $out_dir_ffuf" | tee -a "$out_main"
      awk -F',' 'NR>1{gsub(/"/,"",$0); print $1 " | status="$2" | size="$3}' "$out_dir_ffuf" | tee -a "$out_main"
    else
      echo "[!] ffuf ran but no results (or error). Check $out_dir_ffuf" | tee -a "$out_main"
    fi
    return
  fi

  if [ "$DIR_TOOL" = "gobuster" ]; then
    WORDLIST="$HOME/SecLists/Discovery/Web-Content/common.txt"
    if [ ! -f "$WORDLIST" ]; then
      printf "admin\nlogin\nuploads\nbackup\nbackup.zip\nconfig\ntest\n" > /tmp/gob_small.txt
      WORDLIST="/tmp/gob_small.txt"
    fi
    echo "[gobuster] using wordlist: $WORDLIST" | tee -a "$out_main"
    gobuster dir -u "${target}/" -w "$WORDLIST" -t 25 -s "200,301,302,403" -o "$out_dir_gob" || true
    if [ -s "$out_dir_gob" ]; then
      echo "[+] gobuster results saved to $out_dir_gob" | tee -a "$out_main"
      cat "$out_dir_gob" | tee -a "$out_main"
    else
      echo "[!] gobuster ran but no results (or error). Check $out_dir_gob" | tee -a "$out_main"
    fi
    return
  fi

  # fallback: simple curl loop
  echo "[fallback] using curl + small wordlist" | tee -a "$out_main"
  WL="/tmp/ffuf_fallback_wordlist.txt"
  if [ -f "$HOME/SecLists/Discovery/Web-Content/common.txt" ]; then
    cp "$HOME/SecLists/Discovery/Web-Content/common.txt" "$WL"
  else
    printf "admin\nlogin\nuploads\nbackup\nbackup.zip\nconfig\ntest\n" > "$WL"
  fi
  : > "$out_dir_fallback"
  while IFS= read -r p; do
    url="${target}/${p}"
    resp=$(curl -s -o /dev/null -w "%{http_code} %{size_download}" --max-time 8 "$url" || echo "000 0")
    code=$(echo "$resp" | awk '{print $1}')
    size=$(echo "$resp" | awk '{print $2}')
    if [ "$code" != "404" ] && [ "$code" != "000" ]; then
      echo "$url | status=$code | size=$size" | tee -a "$out_dir_fallback" "$out_main"
    fi
  done < "$WL"

  if [ -s "$out_dir_fallback" ]; then
    echo "[+] fallback results saved to $out_dir_fallback" | tee -a "$out_main"
  else
    echo "[!] no results from fallback" | tee -a "$out_main"
  fi
  echo "" | tee -a "$out_main"
}

# -----------------------------
# Interaktif SQL Injection (sqlmap)
# -----------------------------
scan_sql() {
  echo "[3] 🧪 SQL Injection interactive menu (sqlmap)" | tee -a "$out_main"
  progress

  # Pastikan sqlmap tersedia (clone jika belum)
  if [ ! -d "$HOME/sqlmap" ]; then
    echo "[~] sqlmap tidak ditemukan, mencoba clone ke ~/sqlmap ..." | tee -a "$out_main"
    git clone https://github.com/sqlmapproject/sqlmap.git "$HOME/sqlmap" || {
      echo "[!] Gagal clone sqlmap. Pastikan koneksi internet dan git terpasang." | tee -a "$out_main"
      return 1
    }
  fi

  # Minta URL target (harus ada parameter GET untuk diuji)
  read -p "🔗 Masukkan URL target dengan parameter untuk diuji (contoh: ${target}?id=1): " sqlurl
  if [ -z "$sqlurl" ]; then
    echo "[!] URL kosong — melewati SQL tests." | tee -a "$out_main"
    return 0
  fi

  # helper untuk menjalankan sqlmap dengan opsi dinamis
  run_sqlmap() {
    # argstring should be raw arguments (no surrounding quotes)
    argstring="$1"
    echo "[sqlmap] menjalankan: python3 \$HOME/sqlmap/sqlmap.py -u \"$sqlurl\" $argstring --batch" | tee -a "$out_main"
    # Use eval so multi-arg string expands correctly
    eval python3 "\"\$HOME/sqlmap/sqlmap.py\"" -u "\"$sqlurl\"" $argstring --batch 2>&1 | tee -a "$out_main" || true
  }

  # interactive submenu loop
  while true; do
    echo ""
    echo "SQLi Menu:"
    echo " 1) Detect back-end & basic fingerprint (info)"
    echo " 2) List databases ( --dbs )"
    echo " 3) List tables in a database ( -D <db> --tables )"
    echo " 4) List columns in a table ( -D <db> -T <table> --columns )"
    echo " 5) Dump table ( -D <db> -T <table> --dump )"
    echo " 6) Dump table with limit (dump but only N rows)"
    echo " 0) Kembali ke menu utama"
    read -p "Pilih opsi SQLi: " sopt

    case "$sopt" in
      1)
        run_sqlmap "--banner --fingerprint --current-user --current-db"
        ;;
      2)
        run_sqlmap "--dbs"
        ;;
      3)
        read -p "Masukkan nama database (contoh: mydb): " dbname
        if [ -z "$dbname" ]; then
          echo "[!] Database kosong, lewati." | tee -a "$out_main"
        else
          run_sqlmap "-D $dbname --tables"
        fi
        ;;
      4)
        read -p "Masukkan nama database: " dbname
        read -p "Masukkan nama tabel: " tblname
        if [ -z "$dbname" ] || [ -z "$tblname" ]; then
          echo "[!] DB atau tabel kosong, lewati." | tee -a "$out_main"
        else
          run_sqlmap "-D $dbname -T $tblname --columns"
        fi
        ;;
      5)
        read -p "Masukkan nama database: " dbname
        read -p "Masukkan nama tabel: " tblname
        if [ -z "$dbname" ] || [ -z "$tblname" ]; then
          echo "[!] DB atau tabel kosong, lewati." | tee -a "$out_main"
        else
          echo "[!] PERINGATAN: dump bisa memakan waktu & beban server. Pastikan backup & izin." | tee -a "$out_main"
          read -p "Lanjut dump tabel $dbname.$tblname? (y/N): " confirm
          if [[ "$confirm" =~ ^[Yy]$ ]]; then
            run_sqlmap "-D $dbname -T $tblname --dump"
            echo "[+] Jika sukses, hasil disimpan oleh sqlmap di: ~/.local/share/sqlmap/output/<target>/" | tee -a "$out_main"
          else
            echo "Dibatalkan." | tee -a "$out_main"
          fi
        fi
        ;;
      6)
        read -p "Masukkan nama database: " dbname
        read -p "Masukkan nama tabel: " tblname
        read -p "Masukkan limit (jumlah baris yang ingin diambil, mis. 50): " limit_rows
        if [ -z "$dbname" ] || [ -z "$tblname" ] || [ -z "$limit_rows" ]; then
          echo "[!] Input tidak lengkap, lewati." | tee -a "$out_main"
        else
          echo "[!] Dump terbatas: akan mencoba dump $limit_rows baris dari $dbname.$tblname" | tee -a "$out_main"
          run_sqlmap "-D $dbname -T $tblname --dump --limit=$limit_rows"
        fi
        ;;
      0)
        echo "Kembali ke menu utama." | tee -a "$out_main"
        break
        ;;
      *)
        echo "Pilihan tidak valid." | tee -a "$out_main"
        ;;
    esac
  done
}

# -----------------------------
# XSS scanning (XSStrike)
# -----------------------------
scan_xss() {
  echo "[4] Cek XSS (XSStrike)" | tee -a "$out_main"
  progress
  if [ ! -d "$HOME/XSStrike" ]; then
    echo "[~] XSStrike not found, cloning..." | tee -a "$out_main"
    git clone https://github.com/s0md3v/XSStrike.git "$HOME/XSStrike" >/dev/null 2>&1 || echo "[!] git clone XSStrike failed"
    python3 -m pip install -r "$HOME/XSStrike/requirements.txt" >/dev/null 2>&1 || true
  fi
  read -p "Masukkan URL dengan parameter GET untuk diuji (contoh: ${target}?q=test). Kosong = skip: " xssurl
  if [ -z "${xssurl:-}" ]; then
    echo "[!] XSS skipped (no URL provided)" | tee -a "$out_main"
    return 0
  fi
  python3 "$HOME/XSStrike/xsstrike.py" -u "$xssurl" | tee -a "$out_main" || true
  echo "" | tee -a "$out_main"
}

# main loop
while true; do
  menu
  read -p "Pilih opsi: " opt
  case "$opt" in
    1) scan_port ;;
    2) scan_dir ;;
    3) scan_sql ;;
    4) scan_xss ;;
    5) scan_port; scan_dir; scan_sql; scan_xss ;;
    0) echo "Keluar. Hasil disimpan di $out_main"; exit 0 ;;
    *) echo "Opsi tidak valid" ;;
  esac
done
