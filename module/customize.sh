#!/system/bin/sh
ui_print "Model Spoof 1.0"
ui_print "Butuh Zygisk Next / ReZygisk aktif"

DATA=/data/adb/model_spoof
mkdir -p "$DATA"
if [ ! -f "$DATA/config.txt" ]; then
  echo "# package|MODEL|BRAND|MANUFACTURER|DEVICE|PRODUCT" > "$DATA/config.txt"
  echo "# kolom yang dikosongkan tidak diubah" >> "$DATA/config.txt"
  ui_print "- config.txt dibuat di $DATA"
fi
chmod 0755 "$DATA"
chmod 0644 "$DATA/config.txt"

set_perm_recursive "$MODPATH" 0 0 0755 0644
