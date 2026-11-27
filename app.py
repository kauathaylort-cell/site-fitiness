"""
Portal Saúde & Bem-Estar — CRUD de Login e Autenticação (Flask)

- Persistência em data/database.json (criado automaticamente)
- Senhas com hash pbkdf2:sha256 (werkzeug.security)
- Sessão assinada com app.secret_key carregada do .env
- Decoradores @login_required (401) e @admin_required (403)
- Exclusão lógica (soft delete): campo "excluido"
"""
import json
import os
import re
import secrets
import threading
from datetime import datetime, timedelta
from functools import wraps
from pathlib import Path

from flask import (Flask, abort, flash, g, redirect, render_template,
                   request, session, url_for)
from werkzeug.security import check_password_hash, generate_password_hash

# ---------------------------------------------------------------------------
# CAMINHOS E CONSTANTES
# ---------------------------------------------------------------------------
BASE_DIR = Path(__file__).resolve().parent
ENV_FILE = BASE_DIR / ".env"
DATA_DIR = BASE_DIR / "data"
DB_FILE = DATA_DIR / "database.json"
UPLOAD_DIR = BASE_DIR / "static" / "uploads"
FOTO_PADRAO = "static/images/default_avatar.png"

EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
FUNCOES = ("comum", "admin")

ADMIN_PADRAO = {
    "nome": "Administrador",
    "email": "admin@portal.com",
    "senha": "Admin@123",
}

DICAS = [
    "Beba pelo menos 2 litros de água ao longo do dia.",
    "Caminhe 30 minutos hoje: seu coração agradece.",
    "Inclua uma fruta ou verdura em cada refeição.",
    "Durma de 7 a 9 horas por noite para recuperar corpo e mente.",
    "Faça pausas curtas de respiração profunda durante o trabalho.",
    "Alongue-se ao acordar e antes de dormir.",
    "Reserve um tempo para conversar com quem você gosta.",
]


# ---------------------------------------------------------------------------
# VARIÁVEIS DE AMBIENTE (.env)
# ---------------------------------------------------------------------------
def carregar_env():
    """Carrega o .env (python-dotenv, se instalado; senão um leitor simples)."""
    try:
        from dotenv import load_dotenv
        load_dotenv(ENV_FILE)
        return
    except ImportError:
        pass
    if ENV_FILE.exists():
        for linha in ENV_FILE.read_text(encoding="utf-8").splitlines():
            linha = linha.strip()
            if not linha or linha.startswith("#") or "=" not in linha:
                continue
            chave, valor = linha.split("=", 1)
            os.environ.setdefault(chave.strip(), valor.strip().strip('"').strip("'"))


def garantir_env():
    """Se faltar, cria no .env uma SECRET_KEY aleatória e forte (e o ADMIN_CODE)."""
    carregar_env()
    novas = []
    if not os.environ.get("SECRET_KEY"):
        os.environ["SECRET_KEY"] = secrets.token_hex(32)
        novas.append(f"SECRET_KEY={os.environ['SECRET_KEY']}")
    if not os.environ.get("ADMIN_CODE"):
        os.environ["ADMIN_CODE"] = "admin-2026"
        novas.append("ADMIN_CODE=admin-2026")
    if novas:
        prefixo = "\n" if ENV_FILE.exists() and ENV_FILE.stat().st_size > 0 else ""
        with open(ENV_FILE, "a", encoding="utf-8") as f:
            f.write(prefixo + "\n".join(novas) + "\n")


garantir_env()

# ---------------------------------------------------------------------------
# APLICAÇÃO
# ---------------------------------------------------------------------------
app = Flask(__name__)
app.secret_key = os.environ["SECRET_KEY"]          # assina o cookie de sessão
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    PERMANENT_SESSION_LIFETIME=timedelta(hours=8),
    MAX_CONTENT_LENGTH=3 * 1024 * 1024,            # limite de upload: 3 MB
)


# ---------------------------------------------------------------------------
# PERSISTÊNCIA (data/database.json)
# ---------------------------------------------------------------------------
db_lock = threading.RLock()


def agora():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def gerar_hash(senha):
    return generate_password_hash(senha, method="pbkdf2:sha256")


def salvar_usuarios(usuarios):
    """Grava a lista no JSON (utf-8, ensure_ascii=False, indent=4) de forma atômica."""
    with db_lock:
        DATA_DIR.mkdir(parents=True, exist_ok=True)
        temporario = DB_FILE.with_suffix(".tmp")
        with open(temporario, "w", encoding="utf-8") as f:
            json.dump(usuarios, f, ensure_ascii=False, indent=4)
        os.replace(temporario, DB_FILE)


def carregar_usuarios():
    with db_lock:
        try:
            with open(DB_FILE, "r", encoding="utf-8") as f:
                dados = json.load(f)
        except (FileNotFoundError, json.JSONDecodeError):
            return []
        return dados if isinstance(dados, list) else []


def montar_registro(uid, nome, email, senha, funcao, saude=None):
    """Monta o registro na ordem usada na atividade."""
    saude = saude or {}
    return {
        "id": uid,
        "nome": nome,
        "email": email,
        "senha_hash": gerar_hash(senha),
        "foto_perfil": FOTO_PADRAO,
        "data_cadastro": agora(),          # gerada pelo servidor; somente leitura
        "funcao": funcao if funcao in FUNCOES else "comum",
        "excluido": False,
        "idade": saude.get("idade"),
        "peso": saude.get("peso"),
        "altura": saude.get("altura"),
    }


def inicializar_banco():
    """Cria pastas e o database.json (com admin padrão) se ainda não existirem."""
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    UPLOAD_DIR.mkdir(parents=True, exist_ok=True)
    if not DB_FILE.exists():
        salvar_usuarios([montar_registro(
            1, ADMIN_PADRAO["nome"], ADMIN_PADRAO["email"], ADMIN_PADRAO["senha"], "admin")])


def buscar_por_id(uid):
    for u in carregar_usuarios():
        if u["id"] == uid:
            return u
    return None


def buscar_por_email(email):
    email = (email or "").strip().lower()
    for u in carregar_usuarios():
        if u["email"].lower() == email:
            return u
    return None


def publico(u):
    """Cópia do usuário SEM o hash da senha (é o que vai para os templates)."""
    if not u:
        return None
    return {k: v for k, v in u.items() if k != "senha_hash"}


def eh_ultimo_admin_ativo(usuarios, alvo):
    if alvo["funcao"] != "admin" or alvo["excluido"]:
        return False
    return not any(u["id"] != alvo["id"] and u["funcao"] == "admin" and not u["excluido"]
                   for u in usuarios)


# ---------------------------------------------------------------------------
# FOTO DE PERFIL
# ---------------------------------------------------------------------------
def detectar_extensao(cabecalho):
    """Descobre o tipo real da imagem pelos primeiros bytes."""
    if cabecalho.startswith(b"\x89PNG\r\n\x1a\n"):
        return "png"
    if cabecalho.startswith(b"\xff\xd8\xff"):
        return "jpg"
    if cabecalho.startswith((b"GIF87a", b"GIF89a")):
        return "gif"
    if cabecalho[:4] == b"RIFF" and cabecalho[8:12] == b"WEBP":
        return "webp"
    return None


def salvar_foto(arquivo, uid):
    """Salva em static/uploads/perfil_<id>.<ext>. Retorna (caminho, erro)."""
    cabecalho = arquivo.stream.read(12)
    arquivo.stream.seek(0)
    ext = detectar_extensao(cabecalho)
    if not ext:
        return None, "A foto deve ser uma imagem válida (PNG, JPG, GIF ou WEBP)."
    UPLOAD_DIR.mkdir(parents=True, exist_ok=True)
    for antigo in UPLOAD_DIR.glob(f"perfil_{uid}.*"):
        antigo.unlink(missing_ok=True)
    arquivo.save(UPLOAD_DIR / f"perfil_{uid}.{ext}")
    return f"static/uploads/perfil_{uid}.{ext}", None


def foto_url(caminho):
    """URL da foto (com ?v=mtime para evitar cache depois de trocar a imagem)."""
    caminho = caminho or FOTO_PADRAO
    arquivo = BASE_DIR / caminho
    if not arquivo.exists():
        caminho = FOTO_PADRAO
        arquivo = BASE_DIR / caminho
    try:
        versao = int(arquivo.stat().st_mtime)
    except OSError:
        versao = 0
    return url_for("static", filename=caminho[len("static/"):], v=versao)


# ---------------------------------------------------------------------------
# VALIDAÇÕES
# ---------------------------------------------------------------------------
def validar_dados(nome, email, senha, senha_obrigatoria=True, confirmar=None):
    erros = []
    if len(nome) < 3:
        erros.append("Informe o nome completo (mínimo de 3 caracteres).")
    if len(nome) > 100:
        erros.append("O nome deve ter no máximo 100 caracteres.")
    if not EMAIL_RE.match(email):
        erros.append("Informe um e-mail válido.")
    if senha_obrigatoria or senha:
        if len(senha) < 6:
            erros.append("A senha deve ter no mínimo 6 caracteres.")
        elif confirmar is not None and senha != confirmar:
            erros.append("A confirmação de senha não confere.")
    return erros


def _numero(texto, tipo):
    texto = (texto or "").strip().replace(",", ".")
    if not texto:
        return None, False
    try:
        return tipo(texto), False
    except ValueError:
        return None, True


def validar_saude(idade_txt, peso_txt, altura_txt):
    """Idade (anos), peso (kg) e altura (m) são opcionais. Retorna (dados, erros)."""
    erros, dados = [], {}
    idade, ruim = _numero(idade_txt, int)
    if ruim or (idade is not None and not 0 < idade <= 120):
        erros.append("Idade inválida (use um número inteiro entre 1 e 120).")
    peso, ruim = _numero(peso_txt, float)
    if ruim or (peso is not None and not 20 <= peso <= 400):
        erros.append("Peso inválido (use kg, entre 20 e 400).")
    altura, ruim = _numero(altura_txt, float)
    if altura is not None and altura > 3:               # aceita 175 como 1,75 m
        altura = altura / 100
    if ruim or (altura is not None and not 0.5 <= altura <= 2.5):
        erros.append("Altura inválida (use metros, ex.: 1,75).")
    dados["idade"], dados["peso"], dados["altura"] = idade, peso, (
        round(altura, 2) if altura is not None else None)
    return dados, erros


def texto(valor):
    return "" if valor is None else str(valor)


def codigo_admin_valido(codigo):
    return secrets.compare_digest((codigo or "").encode(), os.environ.get("ADMIN_CODE", "").encode())


# ---------------------------------------------------------------------------
# OPERAÇÕES DE CRUD
# ---------------------------------------------------------------------------
def criar_usuario(nome, email, senha, funcao, foto=None, saude=None):
    """CREATE: valida e-mail único, gera hash e grava com excluido=False."""
    with db_lock:
        usuarios = carregar_usuarios()
        if any(u["email"].lower() == email.lower() for u in usuarios):
            return None, "Este e-mail já está em uso."
        novo_id = max((u["id"] for u in usuarios), default=0) + 1
        novo = montar_registro(novo_id, nome, email, senha, funcao, saude)
        if foto and foto.filename:
            caminho, erro = salvar_foto(foto, novo_id)
            if erro:
                return None, erro
            novo["foto_perfil"] = caminho
        usuarios.append(novo)
        salvar_usuarios(usuarios)
        return novo, None


def atualizar_usuario(uid, nome, email, senha=None, funcao=None, foto=None, saude=None):
    """UPDATE: nome, e-mail e/ou senha (novo hash). data_cadastro nunca muda."""
    with db_lock:
        usuarios = carregar_usuarios()
        alvo = next((u for u in usuarios if u["id"] == uid), None)
        if not alvo:
            return None, "Usuário não encontrado."
        if any(u["id"] != uid and u["email"].lower() == email.lower() for u in usuarios):
            return None, "Este e-mail já está em uso."
        if funcao in FUNCOES and funcao != alvo["funcao"] and eh_ultimo_admin_ativo(usuarios, alvo):
            return None, "Não é possível rebaixar o último administrador ativo."

        if foto and foto.filename:
            caminho, erro = salvar_foto(foto, uid)
            if erro:
                return None, erro
            alvo["foto_perfil"] = caminho

        alvo["nome"] = nome
        alvo["email"] = email
        if senha:                                   # nova senha -> novo hash obrigatório
            alvo["senha_hash"] = gerar_hash(senha)
        if funcao in FUNCOES:
            alvo["funcao"] = funcao
        if saude is not None:
            alvo.update(saude)
        salvar_usuarios(usuarios)
        return alvo, None


def alterar_status(uid, excluido):
    """DELETE lógico (excluido=True) ou reativação (excluido=False)."""
    with db_lock:
        usuarios = carregar_usuarios()
        alvo = next((u for u in usuarios if u["id"] == uid), None)
        if not alvo:
            return None, "Usuário não encontrado."
        if excluido and eh_ultimo_admin_ativo(usuarios, alvo):
            return None, "Não é possível excluir o último administrador ativo."
        alvo["excluido"] = excluido
        salvar_usuarios(usuarios)
        return alvo, None


# ---------------------------------------------------------------------------
# SESSÃO E CONTROLE DE ACESSO
# ---------------------------------------------------------------------------
def usuario_atual():
    """Usuário logado (lido do database.json) ou None. Em cache durante a requisição."""
    if not hasattr(g, "_usuario"):
        usuario = None
        uid = session.get("user_id")
        if uid is not None:
            candidato = buscar_por_id(uid)
            if candidato and not candidato["excluido"]:
                usuario = candidato
        g._usuario = usuario
    return g._usuario


def iniciar_sessao(u):
    """Guarda na sessão apenas o essencial: user_id, email e funcao."""
    session.clear()
    session.permanent = True
    session["user_id"] = u["id"]
    session["email"] = u["email"]
    session["funcao"] = u["funcao"]


def login_required(f):
    """Sem user_id válido na sessão -> HTTP 401."""
    @wraps(f)
    def decorada(*args, **kwargs):
        usuario = usuario_atual()
        if usuario is None:
            session.clear()
            abort(401)
        session["funcao"] = usuario["funcao"]       # mantém a sessão coerente com o banco
        session["email"] = usuario["email"]
        return f(*args, **kwargs)
    return decorada


def admin_required(f):
    """Autenticado, mas session['funcao'] != 'admin' -> HTTP 403."""
    @wraps(f)
    @login_required
    def decorada(*args, **kwargs):
        if session.get("funcao") != "admin":
            abort(403)
        return f(*args, **kwargs)
    return decorada


app.jinja_env.globals["foto_url"] = foto_url     # visível também dentro das macros


@app.context_processor
def injetar_globais():
    return {"usuario_logado": publico(usuario_atual())}


@app.template_filter("data_br")
def data_br(valor):
    try:
        return datetime.strptime(valor, "%Y-%m-%d %H:%M:%S").strftime("%d/%m/%Y %H:%M")
    except (TypeError, ValueError):
        return valor or "-"


# ---------------------------------------------------------------------------
# PÁGINAS PÚBLICAS
# ---------------------------------------------------------------------------
@app.route("/")
def index():
    dica = DICAS[datetime.now().weekday() % len(DICAS)]
    return render_template("index.html", dica=dica)


@app.route("/sobre")
def sobre():
    return render_template("about.html")


@app.route("/imc")
def imc():
    """Calculadora de IMC (cálculo feito no navegador); pré-preenche com os dados do perfil."""
    u = usuario_atual()
    peso = request.args.get("peso") or (texto(u.get("peso")) if u else "")
    altura = request.args.get("altura") or (texto(u.get("altura")) if u else "")
    return render_template("imc.html", peso=peso, altura=altura)


@app.route("/login", methods=["GET", "POST"])
def login():
    if usuario_atual():
        return redirect(url_for("index"))

    email = ""
    erro = None
    if request.method == "POST":
        email = request.form.get("email", "").strip()
        senha = request.form.get("senha", "")
        usuario = buscar_por_email(email)

        if usuario and check_password_hash(usuario["senha_hash"], senha):
            if usuario["excluido"]:
                erro = "Esta conta foi desativada. Procure um administrador para reativá-la."
            else:
                iniciar_sessao(usuario)
                flash(f"Bem-vindo(a), {usuario['nome'].split()[0]}!", "sucesso")
                return redirect(url_for("index"))
        else:
            erro = "E-mail ou senha incorretos. Confira os dados e tente novamente."

    # em caso de falha mantém o e-mail preenchido
    return render_template("login.html", email=email, erro=erro)


@app.route("/esqueci-senha")
def esqueci_senha():
    flash("Para redefinir sua senha, procure um administrador do portal. "
          "Se você ainda consegue entrar, use Perfil → Editar Perfil.", "info")
    return redirect(url_for("login"))


@app.route("/register", methods=["GET", "POST"])
def register():
    if usuario_atual():
        return redirect(url_for("index"))

    form = {"nome": "", "email": "", "funcao": "comum"}
    erros = []
    if request.method == "POST":
        form["nome"] = request.form.get("nome", "").strip()
        form["email"] = request.form.get("email", "").strip()
        form["funcao"] = request.form.get("funcao", "comum")
        senha = request.form.get("senha", "")
        confirmar = request.form.get("confirmar_senha", "")

        erros = validar_dados(form["nome"], form["email"], senha, confirmar=confirmar)
        if form["funcao"] not in FUNCOES:
            form["funcao"] = "comum"
        if form["funcao"] == "admin" and not codigo_admin_valido(request.form.get("codigo_admin")):
            erros.append("Código de autorização de administrador inválido.")

        if not erros:
            novo, erro = criar_usuario(form["nome"], form["email"], senha,
                                       form["funcao"], request.files.get("foto"))
            if erro:
                erros.append(erro)
            else:
                flash("Cadastro realizado com sucesso! Faça login para continuar.", "sucesso")
                return redirect(url_for("login"))

    return render_template("register.html", form=form, erros=erros)


@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    flash("Você saiu da sua conta.", "info")
    return redirect(url_for("login"))


# ---------------------------------------------------------------------------
# ÁREA DO USUÁRIO (autenticado)
# ---------------------------------------------------------------------------
@app.route("/profile")
@login_required
def profile():
    return render_template("profile.html", usuario=publico(usuario_atual()))


@app.route("/usuario/editar", methods=["GET", "POST"])
@login_required
def editar_usuario():
    atual = usuario_atual()
    form = {"nome": atual["nome"], "email": atual["email"], "funcao": atual["funcao"],
            "idade": texto(atual.get("idade")), "peso": texto(atual.get("peso")),
            "altura": texto(atual.get("altura"))}
    erros = []

    if request.method == "POST":
        for campo in ("nome", "email", "idade", "peso", "altura"):
            form[campo] = request.form.get(campo, "").strip()
        form["funcao"] = request.form.get("funcao", atual["funcao"])
        nova = request.form.get("nova_senha", "")

        erros = validar_dados(form["nome"], form["email"], nova, senha_obrigatoria=False)
        saude, erros_saude = validar_saude(form["idade"], form["peso"], form["altura"])
        erros += erros_saude

        if form["funcao"] not in FUNCOES:
            form["funcao"] = atual["funcao"]
        # tornar-se admin exige o código de autorização (evita auto-promoção)
        if form["funcao"] == "admin" and atual["funcao"] != "admin" \
                and not codigo_admin_valido(request.form.get("codigo_admin")):
            erros.append("Código de autorização de administrador inválido.")

        if not erros:
            novo, erro = atualizar_usuario(atual["id"], form["nome"], form["email"],
                                           senha=nova or None, funcao=form["funcao"],
                                           foto=request.files.get("foto"), saude=saude)
            if erro:
                erros.append(erro)
            else:
                session["email"] = novo["email"]
                session["funcao"] = novo["funcao"]
                flash("Perfil atualizado com sucesso!", "sucesso")
                return redirect(url_for("profile"))

    return render_template("editar_usuario.html", modo="self", alvo=publico(atual),
                           form=form, erros=erros)


@app.route("/usuario/excluir", methods=["POST"])
@login_required
def excluir_usuario():
    """Autoexclusão lógica: marca excluido=True, encerra a sessão e bloqueia novos logins."""
    atual = usuario_atual()
    _, erro = alterar_status(atual["id"], True)
    if erro:
        flash(erro, "erro")
        return redirect(url_for("editar_usuario"))
    session.clear()
    flash("Sua conta foi desativada. Sentiremos sua falta!", "info")
    return redirect(url_for("login"))


# ---------------------------------------------------------------------------
# PAINEL ADMINISTRATIVO
# ---------------------------------------------------------------------------
@app.route("/admin")
@admin_required
def admin_dashboard():
    usuarios = carregar_usuarios()
    ativos = [u for u in usuarios if not u["excluido"]]
    limite = datetime.now() - timedelta(days=7)

    def recente(u):
        try:
            return datetime.strptime(u["data_cadastro"], "%Y-%m-%d %H:%M:%S") >= limite
        except (KeyError, ValueError):
            return False

    stats = {
        "total": len(usuarios),
        "ativos": len(ativos),
        "excluidos": len(usuarios) - len(ativos),
        "admins": sum(1 for u in ativos if u["funcao"] == "admin"),
        "novos": sum(1 for u in usuarios if recente(u)),
    }
    lista = [publico(u) for u in sorted(usuarios, key=lambda x: x["id"])]
    return render_template("admin_dashboard.html", usuarios=lista, stats=stats)


@app.route("/admin/usuarios/novo", methods=["GET", "POST"])
@admin_required
def admin_novo():
    form = {"nome": "", "email": "", "funcao": "comum", "idade": "", "peso": "", "altura": ""}
    erros = []
    if request.method == "POST":
        for campo in ("nome", "email", "idade", "peso", "altura"):
            form[campo] = request.form.get(campo, "").strip()
        form["funcao"] = request.form.get("funcao", "comum")
        senha = request.form.get("nova_senha", "")
        confirmar = request.form.get("confirmar_senha", "")

        erros = validar_dados(form["nome"], form["email"], senha, confirmar=confirmar)
        saude, erros_saude = validar_saude(form["idade"], form["peso"], form["altura"])
        erros += erros_saude
        if not erros:
            novo, erro = criar_usuario(form["nome"], form["email"], senha, form["funcao"],
                                       request.files.get("foto"), saude)
            if erro:
                erros.append(erro)
            else:
                flash(f"Usuário {novo['nome']} criado com sucesso.", "sucesso")
                return redirect(url_for("admin_dashboard"))
    return render_template("editar_usuario.html", modo="admin_novo", alvo=None,
                           form=form, erros=erros)


@app.route("/admin/usuarios/<int:uid>/editar", methods=["GET", "POST"])
@admin_required
def admin_editar(uid):
    alvo = buscar_por_id(uid)
    if not alvo:
        abort(404)
    form = {"nome": alvo["nome"], "email": alvo["email"], "funcao": alvo["funcao"],
            "idade": texto(alvo.get("idade")), "peso": texto(alvo.get("peso")),
            "altura": texto(alvo.get("altura"))}
    erros = []

    if request.method == "POST":
        for campo in ("nome", "email", "idade", "peso", "altura"):
            form[campo] = request.form.get(campo, "").strip()
        form["funcao"] = request.form.get("funcao", alvo["funcao"])
        nova = request.form.get("nova_senha", "")

        erros = validar_dados(form["nome"], form["email"], nova, senha_obrigatoria=False)
        saude, erros_saude = validar_saude(form["idade"], form["peso"], form["altura"])
        erros += erros_saude
        if not erros:
            novo, erro = atualizar_usuario(uid, form["nome"], form["email"], senha=nova or None,
                                           funcao=form["funcao"], foto=request.files.get("foto"),
                                           saude=saude)
            if erro:
                erros.append(erro)
            else:
                if uid == session.get("user_id"):       # admin editou a própria conta
                    session["email"] = novo["email"]
                    session["funcao"] = novo["funcao"]
                flash(f"Usuário {novo['nome']} atualizado.", "sucesso")
                return redirect(url_for("admin_dashboard"))
    return render_template("editar_usuario.html", modo="admin_edit", alvo=publico(alvo),
                           form=form, erros=erros)


@app.route("/admin/usuarios/<int:uid>/excluir", methods=["POST"])
@admin_required
def admin_excluir(uid):
    alvo, erro = alterar_status(uid, True)
    if erro:
        flash(erro, "erro")
    elif uid == session.get("user_id"):
        session.clear()
        flash("Sua conta foi desativada.", "info")
        return redirect(url_for("login"))
    else:
        flash(f"Usuário {alvo['nome']} marcado como excluído.", "info")
    return redirect(url_for("admin_dashboard"))


@app.route("/admin/usuarios/<int:uid>/reativar", methods=["POST"])
@admin_required
def admin_reativar(uid):
    alvo, erro = alterar_status(uid, False)
    flash(erro or f"Usuário {alvo['nome']} reativado.", "erro" if erro else "sucesso")
    return redirect(url_for("admin_dashboard"))


# ---------------------------------------------------------------------------
# PÁGINAS DE ERRO (401, 403, 404, 413)
# ---------------------------------------------------------------------------
ERROS = {
    401: {"titulo": "HTTP 401: NÃO AUTORIZADO",
          "subtitulo": "Acesso Restrito",
          "mensagem": "Você precisa estar logado para acessar esta página. "
                      "Por favor, autentique-se para continuar.",
          "botao": "Ir para o Login", "destino": "login"},
    403: {"titulo": "HTTP 403 Forbidden",
          "subtitulo": "Acesso Restrito a Administradores",
          "mensagem": "Sua conta não possui permissão de administrador para acessar esta área.",
          "botao": "Voltar para o Início", "destino": "index"},
    404: {"titulo": "HTTP 404: Página não encontrada",
          "subtitulo": "Endereço inexistente",
          "mensagem": "A página que você tentou acessar não existe ou foi movida.",
          "botao": "Voltar para o Início", "destino": "index"},
    413: {"titulo": "HTTP 413: Arquivo muito grande",
          "subtitulo": "Envio recusado",
          "mensagem": "A foto de perfil deve ter no máximo 3 MB.",
          "botao": "Voltar para o Início", "destino": "index"},
}


def pagina_erro(e):
    return render_template("erro.html", codigo=e.code, **ERROS[e.code]), e.code


for _codigo in ERROS:
    app.register_error_handler(_codigo, pagina_erro)


inicializar_banco()

if __name__ == "__main__":
    # host 0.0.0.0 permite acesso pelo GitHub Codespaces
    app.run(host="0.0.0.0", port=5000, debug=True)
