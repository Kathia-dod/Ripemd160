"""
RIPEMD-160
Referencia: H. Dobbertin, A. Bosselaers, B. Preneel,
"RIPEMD-160: A Strengthened Version of RIPEMD" (1996), ISO/IEC 10118-3.
Grupo 10

Uso por línea de comandos:
  python3 ripemd160.py "texto"  -> hash de un texto
  python3 ripemd160.py -f archivo  -> hash de un archivo
  python3 ripemd160.py --test -> vectores de prueba oficiales
  python3 ripemd160.py --traza "abc"  -> muestra el estado ronda a ronda
  python3 ripemd160.py --hmac CLAVE MSG -> HMAC-RIPEMD160 (RFC 2286)

También se puede importar como módulo: ripemd160_hex("texto") o la clase
RIPEMD160 para procesar datos en pedazos (update/hexdigest), al estilo hashlib.
"""

import struct
import sys

MASK = 0xFFFFFFFF  # todas las operaciones son módulo 2^32

# Valores iniciales del estado (h0..h4), los mismos de MD4/MD5
H_INICIAL = (0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0)

# Constantes aditivas de cada ronda (16 pasos por constante)
K_IZQ = (0x00000000, 0x5A827999, 0x6ED9EBA1, 0x8F1BBCDC, 0xA953FD4E)  # sqrt(2,3,5,7)
K_DER = (0x50A28BE6, 0x5C4DD124, 0x6D703EF3, 0x7A6D76E9, 0x00000000)  # cbrt(2,3,5,7)

# Orden en que cada paso lee las 16 palabras del bloque (80 pasos, línea izquierda)
R_IZQ = (
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
    7, 4, 13, 1, 10, 6, 15, 3, 12, 0, 9, 5, 2, 14, 11, 8,
    3, 10, 14, 4, 9, 15, 8, 1, 2, 7, 0, 6, 13, 11, 5, 12,
    1, 9, 11, 10, 0, 8, 12, 4, 13, 3, 7, 15, 14, 5, 6, 2,
    4, 0, 5, 9, 7, 12, 2, 10, 14, 1, 3, 8, 11, 6, 15, 13,
)
# Lo mismo pero para la línea derecha (el orden es distinto a propósito)
R_DER = (
    5, 14, 7, 0, 9, 2, 11, 4, 13, 6, 15, 8, 1, 10, 3, 12,
    6, 11, 3, 7, 0, 13, 5, 10, 14, 15, 8, 12, 4, 9, 1, 2,
    15, 5, 1, 3, 7, 14, 6, 9, 11, 8, 12, 2, 10, 0, 4, 13,
    8, 6, 4, 1, 3, 11, 15, 0, 5, 12, 2, 13, 9, 7, 10, 14,
    12, 15, 10, 4, 1, 5, 8, 7, 6, 2, 13, 14, 0, 3, 9, 11,
)

# Bits de rotación a la izquierda en cada paso (línea izquierda / derecha)
S_IZQ = (
    11, 14, 15, 12, 5, 8, 7, 9, 11, 13, 14, 15, 6, 7, 9, 8,
    7, 6, 8, 13, 11, 9, 7, 15, 7, 12, 15, 9, 11, 7, 13, 12,
    11, 13, 6, 7, 14, 9, 13, 15, 14, 8, 13, 6, 5, 12, 7, 5,
    11, 12, 14, 15, 14, 15, 9, 8, 9, 14, 5, 6, 8, 6, 5, 12,
    9, 15, 5, 11, 6, 8, 13, 12, 5, 12, 13, 14, 11, 8, 5, 6,
)
S_DER = (
    8, 9, 9, 11, 13, 15, 15, 5, 7, 7, 8, 11, 14, 14, 12, 6,
    9, 13, 15, 7, 12, 8, 9, 11, 7, 7, 12, 7, 6, 15, 13, 11,
    9, 7, 15, 11, 8, 6, 6, 14, 12, 13, 5, 14, 13, 13, 7, 5,
    15, 5, 8, 11, 14, 14, 6, 14, 6, 9, 12, 9, 12, 5, 15, 8,
    8, 5, 12, 9, 12, 5, 14, 6, 8, 13, 6, 5, 15, 13, 11, 11,
)


def rol(x, n):
    """Rota x (32 bits) n posiciones a la izquierda."""
    x &= MASK
    return ((x << n) | (x >> (32 - n))) & MASK


def f(j, x, y, z):
    """Función no lineal de cada ronda; cambia cada 16 pasos (5 rondas en total)."""
    if j < 16:
        return x ^ y ^ z                          # ronda 1: XOR simple
    if j < 32:
        return (x & y) | (~x & z)                 # ronda 2: "si x entonces y, si no z"
    if j < 48:
        return (x | ~y) ^ z                       # ronda 3
    if j < 64:
        return (x & z) | (y & ~z)                 # ronda 4: "si z entonces x, si no y"
    return x ^ (y | ~z)                           # ronda 5


def rellenar(mensaje: bytes) -> bytes:
    """Agrega el bit 1, ceros de relleno hasta completar 448 mod 512, y la
    longitud original en bits al final (8 bytes, little-endian), igual que
    en MD4/MD5."""
    longitud_bits = (8 * len(mensaje)) & 0xFFFFFFFFFFFFFFFF
    m = mensaje + b"\x80"
    m += b"\x00" * ((56 - len(m) % 64) % 64)
    m += struct.pack("<Q", longitud_bits)
    return m


def comprimir(h, bloque: bytes, traza=None):
    """Procesa un bloque de 512 bits con las dos líneas paralelas de 80 pasos
    y combina el resultado con el estado anterior (h)."""
    X = struct.unpack("<16I", bloque)   # 16 palabras de 32 bits, little-endian

    # Ambas líneas arrancan desde el mismo estado
    al, bl, cl, dl, el = h
    ar, br, cr, dr, er = h

    for j in range(80):
        ronda = j // 16

        # paso de la línea izquierda
        t = (al + f(j, bl, cl, dl) + X[R_IZQ[j]] + K_IZQ[ronda]) & MASK
        t = (rol(t, S_IZQ[j]) + el) & MASK
        al, el, dl, cl, bl = el, dl, rol(cl, 10), bl, t

        # paso de la línea derecha (usa las funciones f en orden inverso: f5..f1)
        t = (ar + f(79 - j, br, cr, dr) + X[R_DER[j]] + K_DER[ronda]) & MASK
        t = (rol(t, S_DER[j]) + er) & MASK
        ar, er, dr, cr, br = er, dr, rol(cr, 10), br, t

        if traza is not None and j % 16 == 15:
            traza.append((ronda + 1, (al, bl, cl, dl, el), (ar, br, cr, dr, er)))

    # combinación final: mezcla el estado previo con el resultado de ambas líneas
    h0, h1, h2, h3, h4 = h
    return (
        (h1 + cl + dr) & MASK,
        (h2 + dl + er) & MASK,
        (h3 + el + ar) & MASK,
        (h4 + al + br) & MASK,
        (h0 + bl + cr) & MASK,
    )


def ripemd160(mensaje: bytes, traza=None) -> bytes:
    """Calcula el resumen de 160 bits (20 bytes) de un mensaje completo."""
    h = H_INICIAL
    datos = rellenar(mensaje)
    for i in range(0, len(datos), 64):
        h = comprimir(h, datos[i:i + 64], traza)
    return struct.pack("<5I", *h)        # salida en little-endian


def ripemd160_hex(mensaje) -> str:
    """Igual que ripemd160(), pero devuelve el resultado en hexadecimal."""
    if isinstance(mensaje, str):
        mensaje = mensaje.encode("utf-8")
    return ripemd160(mensaje).hex()


class RIPEMD160:
    """Versión incremental (update/digest), útil para archivos grandes o
    datos que llegan en pedazos, al estilo de hashlib."""

    def __init__(self, datos=b""):
        self._h = H_INICIAL
        self._buffer = b""
        self._longitud = 0
        self.update(datos)

    def update(self, datos: bytes):
        self._longitud += len(datos)
        self._buffer += datos
        while len(self._buffer) >= 64:
            self._h = comprimir(self._h, self._buffer[:64])
            self._buffer = self._buffer[64:]
        return self

    def digest(self) -> bytes:
        h = self._h
        cola = self._buffer + b"\x80"
        cola += b"\x00" * ((56 - len(cola) % 64) % 64)
        cola += struct.pack("<Q", (8 * self._longitud) & 0xFFFFFFFFFFFFFFFF)
        for i in range(0, len(cola), 64):
            h = comprimir(h, cola[i:i + 64])
        return struct.pack("<5I", *h)

    def hexdigest(self) -> str:
        return self.digest().hex()


def hmac_ripemd160(clave: bytes, mensaje: bytes) -> bytes:
    """HMAC-RIPEMD160 (RFC 2286), construido sobre nuestra propia función hash."""
    B = 64
    if len(clave) > B:
        clave = ripemd160(clave)
    clave = clave.ljust(B, b"\x00")
    ipad = bytes(k ^ 0x36 for k in clave)
    opad = bytes(k ^ 0x5C for k in clave)
    return ripemd160(opad + ripemd160(ipad + mensaje))


# Vectores de prueba oficiales tomados del artículo original de RIPEMD-160
VECTORES = [
    (b"", "9c1185a5c5e9fc54612808977ee8f548b2258d31"),
    (b"a", "0bdc9d2d256b3ee9daae347be6f4dc835a467ffe"),
    (b"abc", "8eb208f7e05d987a9b044a8e98c6b087f15a0bfc"),
    (b"message digest", "5d0689ef49d2fae572b881b123a85ffa21595f36"),
    (b"abcdefghijklmnopqrstuvwxyz", "f71c27109c692c1b56bbdceb5b9d2865b3708dbc"),
    (b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
     "12a053384a9c0c88e405a06c27dcf49ada62eb2b"),
    (b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789",
     "b0e20b6e3116640286ed3a87a5713079b21f5189"),
    (b"1234567890" * 8, "9b752e45573d4b39f4dbd3323cab82bf63326bfb"),
    (b"a" * 1_000_000, "52783243c1697bdbe16d37f97f68f08325dc1528"),
]

# Vectores de prueba oficiales de HMAC-RIPEMD160 (RFC 2286, casos 1 y 2)
VECTORES_HMAC = [
    (b"\x0b" * 20, b"Hi There", "24cb4bd67d20fc1a5d2ed7732dcc39377f0a5668"),
    (b"Jefe", b"what do ya want for nothing?",
     "dda6c0213a485a9e24f4742064a7f033b43c4069"),
]


def ejecutar_pruebas():
    """Corre todos los vectores de prueba y muestra OK/FALLA por cada uno."""
    ok = True
    print("Vectores de prueba RIPEMD-160")
    for msg, esperado in VECTORES:
        obtenido = ripemd160(msg).hex()
        estado = "OK " if obtenido == esperado else "FALLA"
        ok &= obtenido == esperado
        etiqueta = repr(msg) if len(msg) <= 30 else f"'a' x {len(msg):,}" if msg == b"a" * len(msg) else repr(msg[:27]) + "..."
        print(f"[{estado}] {etiqueta:<34} {obtenido}")

    # la versión incremental debe dar el mismo resultado que procesar todo junto
    inc = RIPEMD160()
    for _ in range(1000):
        inc.update(b"a" * 1000)
    estado = inc.hexdigest() == VECTORES[-1][1]
    ok &= estado
    print(f"[{'OK ' if estado else 'FALLA'}] modo incremental (1000 x 1000 'a')")

    print("\nVectores HMAC-RIPEMD160 (RFC 2286)")
    for k, m, esperado in VECTORES_HMAC:
        obtenido = hmac_ripemd160(k, m).hex()
        estado = obtenido == esperado
        ok &= estado
        print(f"[{'OK ' if estado else 'FALLA'}] {m.decode():<34} {obtenido}")

    print("\nResultado:", "TODAS LAS PRUEBAS PASARON" if ok else "HAY ERRORES")
    return ok


def mostrar_traza(texto: str):
    """Muestra paso a paso cómo se arma el mensaje y cómo evoluciona el
    estado interno (A,B,C,D,E) ronda a ronda. Sirve para entender o depurar
    el algoritmo."""
    datos = texto.encode("utf-8")
    print(f"Mensaje: {texto!r} ({len(datos)} bytes)")
    rell = rellenar(datos)
    print(f"Tras el relleno: {len(rell)} bytes = {len(rell)//64} bloque(s) de 512 bits")
    print("Primer bloque (16 palabras X[0..15], little-endian):")
    X = struct.unpack("<16I", rell[:64])
    for i in range(0, 16, 4):
        print("   " + "  ".join(f"X[{k:2}]={X[k]:08x}" for k in range(i, i + 4)))
    traza = []
    resumen = ripemd160(datos, traza)
    print("\nEstado (A,B,C,D,E) al final de cada ronda:")
    for ronda, izq, der in traza:
        print(f" Ronda {ronda} izq: " + " ".join(f"{v:08x}" for v in izq))
        print(f"         der: " + " ".join(f"{v:08x}" for v in der))
    print(f"\nRIPEMD-160 = {resumen.hex()}")


def main(argv):
    if len(argv) < 2 or argv[1] in ("-h", "--help"):
        print(__doc__)
        return
    if argv[1] == "--test":
        sys.exit(0 if ejecutar_pruebas() else 1)
    if argv[1] == "--traza":
        mostrar_traza(argv[2] if len(argv) > 2 else "abc")
        return
    if argv[1] == "--hmac":
        print(hmac_ripemd160(argv[2].encode(), argv[3].encode()).hex())
        return
    if argv[1] == "-f":
        h = RIPEMD160()
        with open(argv[2], "rb") as fh:
            for trozo in iter(lambda: fh.read(65536), b""):
                h.update(trozo)
        print(f"{h.hexdigest()}  {argv[2]}")
        return
    print(ripemd160_hex(" ".join(argv[1:])))


if __name__ == "__main__":
    main(sys.argv)
