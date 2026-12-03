# RIPEMD-160

Criptografía clásica, timplementaciòn  de la función de
hash RIPEMD-160.

Página web: https://kathia-dod.github.io/Ripemd160/

## La página (`index.html`)

Funciona en el navegador, sin instalar nada. Corre `ripemd160.py` usando Pyodide para ejecutar Python
dentro del navegador.

* **Texto**: se escribe un texto y se obtiene su hash RIPEMD-160.
* **Archivo**: se sube un archivo y se calcula su hash (modo incremental,
  igual que `-f` en consola).
* **HMAC**: se da una clave y un mensaje, y se obtiene HMAC-RIPEMD160
  (RFC 2286).

La primera carga tarda unos segundos porque el navegador descarga el
intérprete de Python (Pyodide); los cálculos después son instantáneos.

La lógica es la misma que la de `ripemd160.py` en este repositorio: la
página no reimplementa el algoritmo, solo lo ejecuta.

## Programa en Python (`ripemd160.py`)

Requiere Python 3.

```bash
python3 ripemd160.py "texto"            # hash de un texto
python3 ripemd160.py -f archivo         # hash de un archivo
python3 ripemd160.py --test             # vectores de prueba oficiales
python3 ripemd160.py --traza "abc"      # muestra el estado ronda a ronda
python3 ripemd160.py --hmac CLAVE MSG   # HMAC-RIPEMD160 (RFC 2286)
```

También se puede importar como módulo:

```python
from ripemd160 import ripemd160_hex, RIPEMD160, hmac_ripemd160

ripemd160_hex("abc")           # hash de un texto completo
h = RIPEMD160(); h.update(b"hola"); h.hexdigest()   # modo incremental
hmac_ripemd160(b"clave", b"mensaje").hex()
```

## Pruebas

Al correr `python3 ripemd160.py --test` se ejecutan los 9 vectores de
prueba oficiales del artículo original de RIPEMD-160 y los 2 vectores de
HMAC-RIPEMD160 de RFC 2286 (11 casos en total). Todos pasan.

| Entrada | Hash RIPEMD-160 esperado |
|---|---|
| `""` (cadena vacía) | `9c1185a5c5e9fc54612808977ee8f548b2258d31` |
| `"a"` | `0bdc9d2d256b3ee9daae347be6f4dc835a467ffe` |
| `"abc"` | `8eb208f7e05d987a9b044a8e98c6b087f15a0bfc` |
| `"message digest"` | `5d0689ef49d2fae572b881b123a85ffa21595f36` |
| `"abcdefghijklmnopqrstuvwxyz"` | `f71c27109c692c1b56bbdceb5b9d2865b3708dbc` |
| `"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"` | `12a053384a9c0c88e405a06c27dcf49ada62eb2b` |
| `"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"` | `b0e20b6e3116640286ed3a87a5713079b21f5189` |
| `"1234567890"` repetido 8 veces | `9b752e45573d4b39f4dbd3323cab82bf63326bfb` |
| `"a"` repetido 1,000,000 de veces | `52783243c1697bdbe16d37f97f68f08325dc1528` |
| Mismo caso anterior, actualizado en 1000 bloques de 1000 `"a"` (modo incremental) | `52783243c1697bdbe16d37f97f68f08325dc1528` |

Vectores de HMAC-RIPEMD160 (RFC 2286):

| Clave | Mensaje | HMAC-RIPEMD160 esperado |
|---|---|---|
| 20 bytes `0x0b` | `"Hi There"` | `24cb4bd67d20fc1a5d2ed7732dcc39377f0a5668` |
| `"Jefe"` | `"what do ya want for nothing?"` | `dda6c0213a485a9e24f4742064a7f033b43c4069` |

## Convenciones

* Entrada de texto: se codifica en UTF-8 antes de aplicar el hash.
* Relleno del mensaje: se agrega un bit `1`, ceros hasta completar 448 mod
  512, y la longitud original en bits (little-endian), igual que en MD4/MD5.
* Salida: 160 bits (20 bytes), mostrados en hexadecimal.
* HMAC: construido sobre la misma función hash, siguiendo RFC 2104/2286
  (clave rellenada a 64 bytes, `ipad`/`opad` con XOR 0x36/0x5C).

## Referencia

H. Dobbertin, A. Bosselaers, B. Preneel, "RIPEMD-160: A Strengthened
Version of RIPEMD" (1996), ISO/IEC 10118-3.
