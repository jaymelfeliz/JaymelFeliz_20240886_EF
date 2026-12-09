# Mitigación de IP Spoofing mediante uRPF y ACL Antispoofing en Cisco IOS

* **Estudiante:** Jaymel Alfonso Feliz Feliz
* **Matrícula:** 20240886
* **Enlace del Video Demostrativo:** [Ver demostración completa en YouTube / Google Drive](https://TU-ENLACE-DEL-VIDEO-AQUI)

---

## Índice

- [1. Propósito y Objetivos del Laboratorio](#1-propósito-y-objetivos-del-laboratorio)
- [2. Topología de Red y Arquitectura](#2-topología-de-red-y-arquitectura)
- [3. Tabla de Direccionamiento IP](#3-tabla-de-direccionamiento-ip)
- [4. Explicación del Ataque (IP Spoofing) y Riesgos](#4-explicación-del-ataque-ip-spoofing-y-riesgos)
- [5. Estrategia de Mitigación (uRPF y ACL Antispoofing)](#5-estrategia-de-mitigación-urpf-y-acl-antispoofing)
- [6. Evidencias Visuales: Antes, Ataque y Después](#6-evidencias-visuales-antes-ataque-y-después)
- [7. Configuraciones de los Equipos de Red](#7-configuraciones-de-los-equipos-de-red)
- [8. Scripts Utilizados](#8-scripts-utilizados)
- [9. Conclusión](#9-conclusión)

---

## 1. Propósito y Objetivos del Laboratorio
<img width="457" height="187" alt="Captura de pantalla 2026-12-09 093324" src="https://github.com/user-attachments/assets/3a17aff0-b9e7-406b-9c2e-fee8f7069ff4" />

El propósito de esta práctica es demostrar en un entorno controlado y aislado de GNS3 la vulnerabilidad inherente del enrutamiento IP tradicional frente a la suplantación de direcciones de origen (**IP Spoofing**), así como implementar y validar controles perimetrales de defensa en profundidad sobre Cisco IOS.

### Objetivos Específicos
1. Diseñar e implementar una topología funcional con segmentación de red basada en la matrícula **20240886**, verificando conectividad de extremo a extremo antes del incidente.
2. Ejecutar una prueba controlada de envío de paquetes con IP de origen falsificada desde un nodo atacante (**Kali Linux**) hacia un servidor destino (**Linux**), evidenciando la recepción en tiempo real.
3. Analizar el impacto técnico y los riesgos de seguridad asociados a la aceptación de paquetes con origen no verificado.
4. Configurar **Unicast Reverse Path Forwarding (uRPF)** en modo estricto y una **Lista de Control de Acceso (ACL) Antispoofing** en la interfaz de ingreso del router de borde (`R-Edge-20240886`).
5. Comprobar el bloqueo efectivo del tráfico falsificado mediante los contadores de descarte del router, manteniendo operativa la comunicación del usuario legítimo (`PC1-User`).

---

## 2. Topología de Red y Arquitectura
<img width="457" height="187" alt="Captura de pantalla 2026-12-09 093324" src="https://github.com/user-attachments/assets/cece8aef-3f14-4af1-9a15-4d7e2017a274" />

La arquitectura consta de dos dominios de red interconectados mediante dos enrutadores Cisco (`R-Edge-20240886` y `R-Core-20240886`) y un switch Capa 2 (`SW-20240886`):

* **Segmento LAN Usuarios / Atacante (`10.8.10.0/24`):** Agrupa al usuario legítimo (`PC1-User`) y al nodo de pruebas (`Kali-Attacker`) conectados a través de `SW-20240886` hacia la interfaz de ingreso `FastEthernet0/0` de `R-Edge-20240886`.
* **Enlace Inter-Router (`200.8.86.0/30`):** Enlace punto a punto entre `R-Edge-20240886` (`Fa1/0`) y `R-Core-20240886` (`Fa1/0`) con enrutamiento estático bidireccional.
* **Segmento LAN Servidor Destino (`172.16.86.0/24`):** Aloja al servidor víctima (`SRV-Destino`) conectado a `FastEthernet0/0` de `R-Core-20240886`, donde se realiza la captura de paquetes en vivo mediante `tcpdump`.

![Topología GNS3 - Jaymel Feliz 20240886](images/01-topologia-antes.png)

---

## 3. Tabla de Direccionamiento IP

El esquema de direccionamiento está construido a partir de los dígitos de la matrícula **20240886** (empleando los valores **`8`** y **`86`** en los octetos principales de cada subred):

| Dispositivo | Interfaz | Dirección IP / Máscara | Rol en la Topología | Gateway |
| :--- | :--- | :--- | :--- | :--- |
| **R-Edge-20240886** | `FastEthernet0/0` | `10.8.10.1/24` | Gateway LAN Usuarios / Interfaz de ingreso mitigada | — |
| **R-Edge-20240886** | `FastEthernet1/0` | `200.8.86.1/30` | Enlace WAN hacia `R-Core-20240886` | — |
| **R-Core-20240886** | `FastEthernet1/0` | `200.8.86.2/30` | Enlace WAN desde `R-Edge-20240886` | — |
| **R-Core-20240886** | `FastEthernet0/0` | `172.16.86.1/24` | Gateway LAN Servidor Destino | — |
| **SW-20240886** | `Gi0/0` - `Gi0/2` | Capa 2 (VLAN 1) | Conmutación entre `R-Edge`, `PC1` y `Kali` | — |
| **PC1-User** | `eth0` | `10.8.10.10/24` | Equipo usuario legítimo | `10.8.10.1` |
| **Kali-Attacker** | `eth0` | `10.8.10.20/24` | Equipo atacante (envío de paquetes falsificados) | `10.8.10.1` |
| **SRV-Destino** | `eth0` | `172.16.86.10/24` | Servidor destino y captura de tráfico (`tcpdump`) | `172.16.86.1` |
| *IP Falsificada (Spoof)* | *Paquete inyectado* | `10.8.99.50` | Dirección de origen suplantada (red inexistente en `Fa0/0`) | — |

---

## 4. Explicación del Ataque (IP Spoofing) y Riesgos

### Funcionamiento Técnico
El protocolo IPv4 es sin conexión y, por defecto, los enrutadores toman decisiones de reenvío inspeccionando **únicamente la dirección IP de destino** en la cabecera del paquete para buscar la mejor coincidencia en su tabla de enrutamiento. Sin controles adicionales, `R-Edge-20240886` no valida si la dirección IP de origen declarada en el paquete (`10.8.99.50`) pertenece realmente a la subred conectada a su interfaz física de entrada (`10.8.10.0/24`).

Mediante la herramienta `hping3`, el nodo `Kali-Attacker` (`10.8.10.20`) construyó 5 paquetes ICMP Echo Request modificando el campo *Source IP* hacia `10.8.99.50`. El router aceptó y reenvió dichos paquetes hasta `SRV-Destino` (`172.16.86.10`).

### Riesgos Asociados
* **Evasión de Controles de Acceso:** Permite eludir listas de control de acceso (ACLs) o reglas de firewall en servidores destino que confían en direcciones IP específicas.
* **Ataques DDoS por Reflexión y Amplificación:** Un atacante puede enviar solicitudes masivas a servidores públicos suplantando la IP de una víctima, provocando que miles de respuestas saturen el ancho de banda del objetivo real (ej. ataques *Smurf*, *DNS Amplification*).
* **Ofuscación y Dificultad Forense:** Al registrar direcciones de origen falsas en los logs del servidor destino, se oculta la identidad del equipo comprometido que originó el tráfico malicioso.

---

## 5. Estrategia de Mitigación (uRPF y ACL Antispoofing)

Para remediar la vulnerabilidad en la frontera de red, se aplicaron dos controles complementarios en la interfaz de entrada `FastEthernet0/0` de `R-Edge-20240886`:

1. **Unicast Reverse Path Forwarding (uRPF) en Modo Estricto (`ip verify unicast source reachable-via rx`):**
   * Requiere tener habilitado **Cisco Express Forwarding (`ip cef`)**.
   * Por cada paquete recibido en `FastEthernet0/0`, el router consulta su tabla FIB (*Forwarding Information Base*) buscando la ruta de regreso hacia la **IP de origen** del paquete.
   * Si no existe ruta hacia esa IP de origen, o si la ruta de salida apunta a una interfaz distinta a `FastEthernet0/0` (donde llegó el paquete), **uRPF descarta el paquete inmediatamente** antes de ser enrutado.

2. **ACL Antispoofing de Ingreso (`ip access-group ACL_ANTISPOOF_LAN in`):**
   * Implementa un filtro explícito de capa 3 que autoriza únicamente paquetes cuyo origen pertenezca al rango legítimo asignado a esa interfaz (`10.8.10.0/24`).
   * Cualquier paquete con una IP de origen fuera de ese bloque (incluyendo redes privadas no asignadas, direcciones bogon o subredes de otras interfaces locales) coincide con la regla `deny ip any any log`, siendo descartado y contabilizado para auditoría.

---

## 6. Evidencias Visuales: Antes, Ataque y Después

### 6.1. Antes: Conectividad Base Legítima
Verificación de direccionamiento IP en los equipos de red y pruebas de ping exitosas desde `PC1-User` (`10.8.10.10`) y `Kali-Attacker` (`10.8.10.20`) hacia `SRV-Destino` (`172.16.86.10`) antes de iniciar el ataque.
<img width="553" height="174" alt="imagen" src="https://github.com/user-attachments/assets/52b68cc9-3f15-4df2-80f5-43a0b592d620" />
<img width="664" height="166" alt="imagen" src="https://github.com/user-attachments/assets/9ec28f6c-fdc1-419d-920e-1844cf3b30e7" />
<img width="724" height="192" alt="imagen" src="https://github.com/user-attachments/assets/d83635fc-ab97-49db-a087-c0fbe1859840" />


### 6.2. Durante el Ataque: Envío y Captura de IP Falsificada (`10.8.99.50`)
Ejecución de `hping3 -1 -c 5 -a 10.8.99.50 172.16.86.10` desde Kali Linux junto con la captura en vivo mediante `tcpdump` en `SRV-Destino`, evidenciando la recepción de los paquetes con origen falsificado.
<img width="920" height="303" alt="Captura de pantalla 2026-12-09 093234" src="https://github.com/user-attachments/assets/da02cedd-f947-4919-a11b-f80dd4a8fa4c" />

### 6.3. Después: Mitigación Activa, Contadores de Descarte y Tráfico Legítimo
Repetición del ataque tras aplicar **uRPF** y **ACL Antispoofing** en `R-Edge-20240886`: los paquetes falsificados son bloqueados (incrementando los contadores de descarte), mientras el tráfico legítimo desde `PC1-User` continúa operando con normalidad.
<img width="418" height="115" alt="Captura de pantalla 2026-12-09 093726" src="https://github.com/user-attachments/assets/10cddbfe-9899-4a43-bd6c-276fc4a73136" />

<img width="1524" height="529" alt="imagen" src="https://github.com/user-attachments/assets/b6c52faf-b709-47f7-a6de-1f2ba41a38d3" />


---

## 7. Configuraciones de los Equipos de Red

Los archivos de configuración completos y depurados de cada equipo de red se encuentran disponibles en la carpeta


---

## 8. Scripts Utilizados

Los comandos y rutinas empleadas para la captura en el servidor destino y la ejecución controlada de las pruebas de spoofing se encuentran documentados en [`scripts/pruebas-spoofing.sh`](scripts/pruebas-spoofing.sh):

```bash
# Captura en vivo en SRV-Destino (172.16.86.10)
tcpdump -i eth0 -n icmp

# Envío controlado de 5 paquetes con origen falsificado desde Kali-Attacker
hping3 -1 -c 5 -a 10.8.99.50 172.16.86.10
```

---

## 9. Conclusión

La validación práctica confirma que la infraestructura de enrutamiento sin verificación de origen es vulnerable a la suplantación de direcciones IP, permitiendo que paquetes forjados atraviesen la red hasta alcanzar los servidores internos. La implementación conjunta de **uRPF en modo estricto** y una **ACL Antispoofing** en la interfaz de ingreso del router de borde mitiga eficazmente este vector de ataque en el primer salto, descartando el tráfico malicioso con mínimo impacto de procesamiento gracias a CEF y garantizando la continuidad operativa de los usuarios legítimos.
