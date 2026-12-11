#!/usr/bin/env python3
"""cofre.py: tranca e destranca as listas de contatos das páginas HTML com senha.

A página trancada guarda o <script> com os dados criptografado (AES-256-GCM,
chave derivada com PBKDF2-SHA256). O navegador só decifra depois que a senha
correta é digitada. Nada em texto puro fica no arquivo publicado.

Uso:
  python3 tools/cofre.py lock   ENTRADA.html SAIDA.html     # página aberta -> trancada
  python3 tools/cofre.py unlock ENTRADA.html SAIDA.html     # trancada -> aberta (para editar)
  python3 tools/cofre.py check  ENTRADA.html                # testa a senha sem gravar nada

Página dividida (Contatos Charles / Contatos Igor), uma senha para cada metade:
  python3 tools/cofre.py lock2   ENTRADA.html SAIDA.html    # página completa -> duas metades trancadas
  python3 tools/cofre.py unlock2 ENTRADA.html SAIDA.html    # duas metades -> página completa (para editar)
As senhas vêm de COFRE_SENHA_CHARLES e COFRE_SENHA_IGOR (ou são pedidas no terminal).
Cada número vai sempre para a mesma pessoa (owner()), então contatos novos se dividem sozinhos:
basta editar a página completa e trancar de novo com lock2. A metade de um não contém os números do outro.

A senha vem da variável de ambiente COFRE_SENHA ou é pedida no terminal.
Nunca faça commit de uma página destrancada.
"""
from __future__ import annotations

import argparse
import base64
import getpass
import html
import json
import logging
import os
import re
import sys
from pathlib import Path

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.exceptions import InvalidTag

LOG = logging.getLogger("cofre")
ITERATIONS = 310_000
MIN_PASSWORD = 8
START, END = "<!--cofre:inicio-->", "<!--cofre:fim-->"
SCRIPT_RE = re.compile(r"<script>(.*?)</script>", re.S)
BLOCK_RE = re.compile(re.escape(START) + r".*?" + re.escape(END), re.S)
DATA_RE = re.compile(r'<script id="cofre-data" type="application/json">(.*?)</script>', re.S)

LOADER = r"""
<style>
#cofre{position:fixed;inset:0;z-index:2147483647;display:flex;align-items:center;justify-content:center;padding:16px;background:#0b0f0d;color:#f2f5f3;font:15px/1.4 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif}
#cofre form{width:100%;max-width:340px;display:flex;flex-direction:column;gap:12px}
#cofre h2{margin:0;font-size:22px;letter-spacing:-.02em}
#cofre p{margin:0;color:#9aa6a0;font-size:13px}
#cofre input[type=password]{font-size:16px;padding:12px 14px;border-radius:10px;border:1px solid #2b3530;background:#141a17;color:#f2f5f3;outline:none}
#cofre input[type=password]:focus{border-color:#3fb37f}
#cofre label{display:flex;gap:8px;align-items:center;color:#9aa6a0;font-size:13px}
#cofre button{font-size:15px;font-weight:600;padding:12px;border:0;border-radius:10px;background:#0f7a52;color:#fff;cursor:pointer}
#cofre button:disabled{opacity:.6;cursor:wait}
#cofre .err{color:#ff8a80;min-height:18px}
</style>
<div id="cofre"><form autocomplete="off">
<h2>Área privada</h2><p>Digite a senha para ver os contatos.</p>
<input type="password" id="cofre-senha" placeholder="Senha" autofocus required>
<label><input type="checkbox" id="cofre-lembrar"> Lembrar neste aparelho</label>
<button type="submit">Entrar</button><div class="err" id="cofre-err"></div>
</form></div>
<script id="cofre-data" type="application/json">__DATA__</script>
<script>
(function(){
  var K='cofre-senha', box=document.getElementById('cofre'), form=box.querySelector('form');
  var inp=document.getElementById('cofre-senha'), rem=document.getElementById('cofre-lembrar'), err=document.getElementById('cofre-err');
  var P=JSON.parse(document.getElementById('cofre-data').textContent);
  function b64(s){var b=atob(s),u=new Uint8Array(b.length);for(var i=0;i<b.length;i++)u[i]=b.charCodeAt(i);return u}
  function get(st){try{return st.getItem(K)}catch(e){return null}}
  function put(st,v){try{st.setItem(K,v)}catch(e){}}
  function del(st){try{st.removeItem(K)}catch(e){}}
  async function open1(pw,Q){
    var base=await crypto.subtle.importKey('raw',new TextEncoder().encode(pw),'PBKDF2',false,['deriveKey']);
    var key=await crypto.subtle.deriveKey({name:'PBKDF2',salt:b64(Q.s),iterations:Q.n,hash:'SHA-256'},base,{name:'AES-GCM',length:256},false,['decrypt']);
    return crypto.subtle.decrypt({name:'AES-GCM',iv:b64(Q.i)},key,b64(Q.c));
  }
  async function open(pw){
    var ks=P.k||[P],plain=null;
    for(var j=0;j<ks.length&&!plain;j++){try{plain=await open1(pw,ks[j])}catch(e){}}
    if(!plain)throw new Error('senha');
    var s=document.createElement('script');s.textContent=new TextDecoder().decode(plain);
    box.remove();document.body.appendChild(s);
  }
  async function tryOpen(pw,remember,silent){
    var btn=form.querySelector('button');btn.disabled=true;err.textContent='';
    try{await open(pw);put(sessionStorage,pw);if(remember)put(localStorage,pw);return true}
    catch(e){if(!silent)err.textContent=(window.crypto&&crypto.subtle)?'Senha incorreta.':'Abra a página por https para destrancar.';
      del(sessionStorage);del(localStorage);btn.disabled=false;inp.value='';inp.focus();return false}
  }
  form.addEventListener('submit',function(ev){ev.preventDefault();tryOpen(inp.value,rem.checked,false)});
  var saved=get(sessionStorage)||get(localStorage);if(saved)tryOpen(saved,false,true);
})();
</script>
"""


def derive(password: str, salt: bytes, iterations: int) -> bytes:
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=iterations)
    return kdf.derive(password.encode("utf-8"))


def get_password(confirm: bool) -> str:
    pw = os.environ.get("COFRE_SENHA")
    if pw is None:
        pw = getpass.getpass("Senha: ")
        if confirm and getpass.getpass("Repita a senha: ") != pw:
            raise SystemExit("As senhas não conferem.")
    if len(pw) < MIN_PASSWORD:
        raise SystemExit(f"A senha precisa ter pelo menos {MIN_PASSWORD} caracteres.")
    return pw


DATA_NAMES = ("DATA", "CONT", "LEADS", "MED", "MED2", "TIRZE")
PEOPLE = ("charles", "igor")
WHO_RE = re.compile(r"let who='\w+';[^\n]*")


def owner(number: str) -> str:
    """Mesma regra do ownerOf() da página: FNV-1a do número nacional, par = charles, ímpar = igor."""
    d = re.sub(r"\D", "", str(number))
    if len(d) >= 12 and d.startswith("55"):
        d = d[2:]
    if len(d) == 10:
        d = d[:2] + "9" + d[2:]
    h = 2166136261
    for ch in d:
        h ^= ord(ch)
        h = (h * 16777619) & 0xFFFFFFFF
    return "igor" if h % 2 else "charles"


def _literals(script: str):
    dec = json.JSONDecoder()
    out = {}
    for name in DATA_NAMES:
        i = script.index("const " + name + "=") + len(name) + 7
        if script[i] == "(":
            i += 1
        value, end = dec.raw_decode(script, i)
        out[name] = (i, end, value)
    return out


def _rebuild(script: str, values: dict) -> str:
    spans = _literals(script)
    for name in sorted(DATA_NAMES, key=lambda n: -spans[n][0]):
        i, end, _ = spans[name]
        script = script[:i] + json.dumps(values[name], ensure_ascii=False, separators=(",", ":")) + script[end:]
    return script


def split_script(script: str, who: str) -> str:
    v = {n: val for n, (_, _, val) in _literals(script).items()}
    mine = lambda n: owner(n) == who
    out = {
        "DATA": {k: [r for r in rows if mine(r["t"])] for k, rows in v["DATA"].items()},
        "CONT": [r for r in v["CONT"] if mine(r[0])],
        "LEADS": [t for t in v["LEADS"] if mine(t)],
        "MED": [r for r in v["MED"] if mine(r[0])],
        "MED2": {g: "".join(s[i:i + 9] for i in range(0, len(s), 9) if mine(g + s[i:i + 9])) for g, s in v["MED2"].items()},
        "TIRZE": [r for r in v["TIRZE"] if mine(r[0])],
    }
    script = _rebuild(script, out)
    script, n = WHO_RE.subn(f"let who='{who}';/*cofre:quem*/", script, count=1)
    if n != 1:
        raise SystemExit("Não achei a linha 'let who=' na página.")
    return script


def merge_scripts(parts: list) -> str:
    vals = [{n: val for n, (_, _, val) in _literals(s).items()} for s in parts]
    out = {"DATA": {}, "CONT": [], "LEADS": [], "MED": [], "MED2": {}, "TIRZE": []}
    for v in vals:
        for k, rows in v["DATA"].items():
            out["DATA"].setdefault(k, []).extend(rows)
        for n in ("CONT", "LEADS", "MED", "TIRZE"):
            out[n].extend(v[n])
        for g, s in v["MED2"].items():
            out["MED2"][g] = out["MED2"].get(g, "") + s
    script = _rebuild(parts[0], out)
    return WHO_RE.sub("let who='charles';/*cofre:quem*/", script, count=1)


def _encrypt(plain: str, password: str) -> dict:
    salt, iv = os.urandom(16), os.urandom(12)
    ct = AESGCM(derive(password, salt, ITERATIONS)).encrypt(iv, plain.encode("utf-8"), None)
    return {"n": ITERATIONS, "s": base64.b64encode(salt).decode(), "i": base64.b64encode(iv).decode(),
            "c": base64.b64encode(ct).decode()}


def _decrypt(p: dict, password: str):
    try:
        return AESGCM(derive(password, base64.b64decode(p["s"]), int(p["n"]))).decrypt(
            base64.b64decode(p["i"]), base64.b64decode(p["c"]), None).decode("utf-8")
    except InvalidTag:
        return None


def lock2(text: str, passwords: dict) -> str:
    if START in text:
        raise SystemExit("A página já está trancada.")
    scripts = list(SCRIPT_RE.finditer(text))
    if len(scripts) != 1:
        raise SystemExit(f"Esperava 1 <script> sem atributos com os dados; achei {len(scripts)}.")
    m = scripts[0]
    if passwords["charles"] == passwords["igor"]:
        raise SystemExit("As duas senhas precisam ser diferentes.")
    keys = [dict(_encrypt(split_script(m.group(1), who), passwords[who])) for who in PEOPLE]
    payload = json.dumps({"v": 2, "k": keys})
    return text[:m.start()] + START + LOADER.replace("__DATA__", payload) + END + text[m.end():]


def unlock2(text: str, passwords: dict) -> str:
    block, data = BLOCK_RE.search(text), DATA_RE.search(text)
    if not block or not data:
        raise SystemExit("A página não está trancada (marcadores do cofre ausentes).")
    p = json.loads(html.unescape(data.group(1)))
    if "k" not in p:
        raise SystemExit("Esta página tem uma senha só; use unlock.")
    parts = {}
    for who in PEOPLE:
        for k in p["k"]:
            plain = _decrypt(k, passwords[who])
            if plain is not None:
                parts[who] = plain
                break
        else:
            raise SystemExit(f"Senha de {who} incorreta.")
    full = merge_scripts([parts["charles"], parts["igor"]])
    return text[:block.start()] + "<script>" + full + "</script>" + text[block.end():]


def lock(text: str, password: str) -> str:
    if START in text:
        raise SystemExit("A página já está trancada.")
    scripts = list(SCRIPT_RE.finditer(text))
    if len(scripts) != 1:
        raise SystemExit(f"Esperava 1 <script> sem atributos com os dados; achei {len(scripts)}.")
    m = scripts[0]
    salt, iv = os.urandom(16), os.urandom(12)
    ct = AESGCM(derive(password, salt, ITERATIONS)).encrypt(iv, m.group(1).encode("utf-8"), None)
    payload = json.dumps({"v": 1, "n": ITERATIONS, "s": base64.b64encode(salt).decode(),
                          "i": base64.b64encode(iv).decode(), "c": base64.b64encode(ct).decode()})
    block = START + LOADER.replace("__DATA__", payload) + END
    LOG.info("script de %d caracteres trancado", len(m.group(1)))
    return text[:m.start()] + block + text[m.end():]


def unlock(text: str, password: str) -> str:
    block = BLOCK_RE.search(text)
    data = DATA_RE.search(text)
    if not block or not data:
        raise SystemExit("A página não está trancada (marcadores do cofre ausentes).")
    p = json.loads(html.unescape(data.group(1)))
    for k in p.get("k", [p]):
        plain = _decrypt(k, password)
        if plain is not None:
            return text[:block.start()] + "<script>" + plain + "</script>" + text[block.end():]
    raise SystemExit("Senha incorreta ou arquivo corrompido.")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("acao", choices=["lock", "unlock", "check", "lock2", "unlock2"])
    ap.add_argument("entrada", type=Path)
    ap.add_argument("saida", type=Path, nargs="?")
    ap.add_argument("-v", "--verbose", action="store_true", help="mostra detalhes")
    a = ap.parse_args()
    logging.basicConfig(level=logging.INFO if a.verbose else logging.WARNING, format="%(levelname)s %(message)s")
    if a.acao != "check" and a.saida is None:
        ap.error("informe o arquivo de SAIDA")
    try:
        text = a.entrada.read_text(encoding="utf-8")
    except OSError as e:
        raise SystemExit(f"Não consegui ler {a.entrada}: {e}")
    if a.acao in ("lock2", "unlock2"):
        pws = {}
        for who in PEOPLE:
            v = os.environ.get("COFRE_SENHA_" + who.upper()) or getpass.getpass(f"Senha de {who}: ")
            if len(v) < MIN_PASSWORD:
                raise SystemExit(f"A senha de {who} precisa ter pelo menos {MIN_PASSWORD} caracteres.")
            pws[who] = v
        out = lock2(text, pws) if a.acao == "lock2" else unlock2(text, pws)
        a.saida.parent.mkdir(parents=True, exist_ok=True)
        a.saida.write_text(out, encoding="utf-8")
        print(f"{a.acao}: {a.entrada} -> {a.saida}")
        return 0
    pw = get_password(confirm=a.acao == "lock")
    if a.acao == "check":
        unlock(text, pw)
        print("Senha correta.")
        return 0
    out = lock(text, pw) if a.acao == "lock" else unlock(text, pw)
    a.saida.parent.mkdir(parents=True, exist_ok=True)
    a.saida.write_text(out, encoding="utf-8")
    print(f"{a.acao}: {a.entrada} -> {a.saida}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
