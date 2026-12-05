#!/usr/bin/env python3
"""cofre.py: tranca e destranca as listas de contatos das páginas HTML com senha.

A página trancada guarda o <script> com os dados criptografado (AES-256-GCM,
chave derivada com PBKDF2-SHA256). O navegador só decifra depois que a senha
correta é digitada. Nada em texto puro fica no arquivo publicado.

Uso:
  python3 tools/cofre.py lock   ENTRADA.html SAIDA.html     # página aberta -> trancada
  python3 tools/cofre.py unlock ENTRADA.html SAIDA.html     # trancada -> aberta (para editar)
  python3 tools/cofre.py check  ENTRADA.html                # testa a senha sem gravar nada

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
  async function open(pw){
    var base=await crypto.subtle.importKey('raw',new TextEncoder().encode(pw),'PBKDF2',false,['deriveKey']);
    var key=await crypto.subtle.deriveKey({name:'PBKDF2',salt:b64(P.s),iterations:P.n,hash:'SHA-256'},base,{name:'AES-GCM',length:256},false,['decrypt']);
    var plain=await crypto.subtle.decrypt({name:'AES-GCM',iv:b64(P.i)},key,b64(P.c));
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
    try:
        plain = AESGCM(derive(password, base64.b64decode(p["s"]), int(p["n"]))).decrypt(
            base64.b64decode(p["i"]), base64.b64decode(p["c"]), None)
    except InvalidTag:
        raise SystemExit("Senha incorreta ou arquivo corrompido.")
    return text[:block.start()] + "<script>" + plain.decode("utf-8") + "</script>" + text[block.end():]


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("acao", choices=["lock", "unlock", "check"])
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
