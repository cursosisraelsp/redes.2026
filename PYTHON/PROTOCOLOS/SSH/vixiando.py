import subprocess
import threading
from scapy.all import sniff, IP, TCP

# 1. Función para capturar paquetes con Scapy (equivalente a tu tcpdump)
def monitorear_red():
    print("[*] Iniciando captura de red (paquetes SYN al puerto 22) en enp0s3...")
    
    def procesar_paquete(pkt):
        if IP in pkt and TCP in pkt:
            ip_origen = pkt[IP].src
            puerto_origen = pkt[TCP].sport
            print(f"[RED - SYN] Intento de conexión TCP desde {ip_origen}:{puerto_origen}")

    # Usamos el mismo filtro BPF de tcpdump
    sniff(
        iface="enp0s3",
        filter="tcp port 22 and tcp[13] & 18 == 2",
        prn=procesar_paquete,
        store=False  # Evita que los paquetes se acumulen en la memoria RAM
    )

# 2. Función para leer los logs en tiempo real (equivalente a journalctl -f)
def monitorear_logs():
    print("[*] Iniciando lectura de logs de SSH en journalctl...")
    
    # En Debian moderno el servicio suele ser 'ssh' o 'sshd'. 
    # Filtramos directamente con -u para mayor eficiencia que usar grep.
    comando = ["journalctl", "-u", "ssh", "-u", "sshd", "-f", "-n", "0"]
    
    proceso = subprocess.Popen(
        comando,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True
    )

    try:
        for linea in proceso.stdout:
            print(f"[LOG - SSH] {linea.strip()}")
    except KeyboardInterrupt:
        proceso.terminate()

# 3. Ejecución simultánea usando hilos
if __name__ == "__main__":
    hilo_red = threading.Thread(target=monitorear_red, daemon=True)
    hilo_logs = threading.Thread(target=monitorear_logs, daemon=True)

    hilo_red.start()
    hilo_logs.start()

    try:
        # Mantiene el programa principal activo esperando a Ctrl+C
        hilo_red.join()
        hilo_logs.join()
    except KeyboardInterrupt:
        print("\n[!] Deteniendo el monitoreo...")

