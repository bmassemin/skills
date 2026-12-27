"""Consultation locale de Froid industriel. Bibliothèque standard Python et SQLite FTS5."""
import argparse
import hashlib
import re
import sqlite3
import sys
import unicodedata
from pathlib import Path

SKILL = Path(__file__).resolve().parents[1]
BASE = SKILL / "data" / "froid.sqlite"
PDF = SKILL / "Froid.pdf"
if not PDF.is_file():
    PDF = Path.cwd() / "Froid.pdf"


def normaliser(s):
    s = unicodedata.normalize("NFKD",s.lower().replace("œ","oe"))
    s = "".join(x for x in s if not unicodedata.combining(x))
    s = re.sub(r"\br[\s-]+(?=\d)", "r", s)
    s = re.sub(r"\bsous[\s-]*refroid", "sousrefroid", s)
    return " ".join(re.findall(r"[a-z0-9]+",s))


VIDES = set("""a au aux avec c ce ces cette chez comment d dans de des du elle en est et il j je l la le les leur m ma me mes mon n ne on ou par pas plus pour pourquoi qu que quelle quel qui s sa se si son sur t un une y ai avons fait quand apres en mon nous ca peux tu tres trop""".split())
ALIAS = {
    "evapo":"evaporateur","evap":"evaporateur","condens":"condenseur","cond":"condenseur",
    "comp":"compresseur","compres":"compresseur","compresso":"compresseur","ventilo":"ventilateur",
    "ventil":"ventilation","aspi":"aspiration","asp":"aspiration","refoul":"refoulement",
    "temp":"temperature","frigo":"froid","degi":"degivrage","degiv":"degivrage","det":"detendeur",
    "sc":"surchauffe","sr":"sousrefroidissement","sh":"surchauffe","surch":"surchauffe",
    "nh3":"ammoniac","r717":"ammoniac","r744":"co2","chiller":"refroidisseur","fluide":"frigorigene",
    "haute":"eleve","haut":"eleve","elevee":"eleve","forte":"eleve","fort":"eleve",
    "basse":"faible","bas":"faible","nulle":"nul","givree":"givre","givrage":"givre",
    "gelee":"gele","glacee":"glace","coupure":"coupe","declenche":"coupe","alarme":"defaut",
    "securite":"defaut","surchauffe":"surchauffe","chaude":"chaud","chauffe":"chaud",
    "brulant":"chaud","vibration":"vibre","vibrations":"vibre","vibrer":"vibre",
    "demarrer":"demarre","cavite":"cavitation","fuit":"fuite","fuyard":"fuite",
    "insuffisant":"faible","insuffisante":"faible","insuffisamment":"mal","retourne":"revient",
    "chute":"baisse","augmente":"monte","augmentation":"monte","remonte":"monte",
    "deshydrate":"deshydratation","sechent":"seche","seche":"sec","oscillation":"oscille",
    "cognement":"claque","claquement":"claque","tremble":"vibre","arret":"arrete",
}
EQUIV = {
    "bp":["basse pression","pression evaporation","pression aspiration"],
    "hp":["haute pression","pression condensation","pression refoulement"],
    "sc":["surchauffe"],"sr":["sousrefroidissement"],"cop":["coefficient de performance"],
    "ammoniac":["nh3","r717"],"co2":["r744"],"nh3":["ammoniac","r717"],"r717":["ammoniac","nh3"],
    "r744":["co2"],"frigorigene":["fluide"],"givre":["givrage"],"givrage":["givre"],
    "glycol":["glycolee"],"pompage":["instable"],"pac":["pompe a chaleur"],
}


def mots(s, diagnostic=False):
    s = normaliser(s)
    for forme,cible in (("haute pression","hp"),("basse pression","bp"),
                        ("anti gel","antigel"),("souscharge","sous charge"),
                        ("pump down","pumpdown"),("gaz carbonique","co2")):
        s = s.replace(forme,cible)
    vides = VIDES - {"pas","plus","trop"} if diagnostic else VIDES
    return [w for w in s.split() if w not in vides and not w.isdigit()]


def cle(w):
    if len(w)>4 and w.endswith("s") and not w.endswith(("ss","ps")):
        w=w[:-1]
    return ALIAS.get(w,w)


def classer(c, saisie):
    saisie=normaliser(saisie)
    saisie=re.sub(r"\b(?:pas de|aucune?|sans|ni) (?:givre|givrage|glace|fuite|bulles?|bruit|vibrations?|alarme|defaut)\b"," ",saisie)
    saisie=re.sub(r"\b(?:hp|bp|surchauffe|sc|sr) (?:est |reste )?(?:normale?|ok)\b"," ",saisie)
    termes = [cle(w) for w in mots(saisie,True)]
    q = set(termes)
    classement = []
    for fiche in c.execute("SELECT * FROM pistes"):
        scores = []
        for expression in fiche["indices"].split(","):
            chaine = [cle(w) for w in mots(expression,True)]
            crit = set(chaine)
            if not crit or not crit <= q:
                continue
            phrase = " ".join(termes)
            suite = f" {' '.join(chaine)} " in f" {phrase} "
            if not suite and crit & {"pas","plus","trop"}:
                continue
            if len(crit)==1 and chaine[0] in ("hp","bp") and re.search(
                    r"\b(?:hp (?:trop )?faible|bp (?:trop )?eleve)\b",phrase):
                continue
            if not suite and len(crit)==2 and crit & {"eleve","faible","nul","chaud"}:
                if f" {' '.join(reversed(chaine))} " not in f" {phrase} " and not any(
                        f" {chaine[0]} {mod} {chaine[1]} " in f" {phrase} " for mod in ("trop","assez","peu")):
                    continue
            scores.append(len(crit) + 0.3*suite)
        if scores:
            classement.append((max(scores)+0.06*min(len(scores),4),fiche))
    return sorted(classement, key=lambda x:-x[0])


def etiquette(c,n):
    folio = c.execute("SELECT imprime FROM pages WHERE pdf=?",(n,)).fetchone()[0]
    return f"Froid.pdf · PDF {n}" + (f" · livre p. {folio}" if folio else "")


def fiche_texte(c,fiche,detail=False):
    code = fiche["code"]
    print(f"\n[{code}] {fiche['titre']}")
    print("Question possible —",fiche["question"])
    print("Piste à vérifier —",fiche["interpretation"])
    for n,r in c.execute("SELECT pdf,repere FROM preuves WHERE code=? ORDER BY rowid",(code,)):
        print(f"  {etiquette(c,n)} · {r}")
        if detail:
            t = c.execute("SELECT texte FROM pages WHERE pdf=?",(n,)).fetchone()[0]
            # La normalisation peut changer les longueurs. Retrouver la position par mot.
            cible = normaliser(r)
            pos = normaliser(t).index(cible)
            lo,hi = 0,len(t)
            while hi-lo>1:
                k = (lo+hi)//2
                if len(normaliser(t[:k])) <= pos:
                    lo=k
                else:
                    hi=k
            print("  …"+t[max(0,lo-210):lo+len(r)+240]+"…")


def alternatives(w):
    variantes = [w,*EQUIV.get(w,[])]
    if w in ALIAS and ALIAS[w] not in ("monte","eleve","faible"):
        variantes.append(ALIAS[w])
    if w.endswith("s") and len(w)>4:
        variantes.append(w[:-1])
    return list(dict.fromkeys(variantes))


def chercher(c,saisie,limite,exact=False,chapitre=None):
    repere = re.search(r"\b(figure|fig\.?|tableau|tab\.?)\s*(\d{1,2})\.(\d{1,3})\b",saisie,re.I)
    if repere:
        genre = "figure" if repere[1].lower().startswith("f") else "tableau"
        saisie = f"{genre} {repere[2]}.{repere[3]}"
        exact = True
    if exact:
        termes = [[normaliser(saisie)]] if normaliser(saisie) else []
    else:
        termes = [alternatives(w) for w in dict.fromkeys(mots(saisie))][:18]
    if not termes:
        print("Préciser un terme technique ou une expression.")
        return []
    def fts(v):
        return '"'+v+'"' + ('*' if not exact and len(v)>=5 and ' ' not in v and not v[0].isdigit() else '')
    req = " OR ".join("("+ " OR ".join(fts(v) for v in group)+")" for group in termes)
    sql = """SELECT p.pdf, p.rubrique, p.texte, recherche.contenu, -bm25(recherche,1,0.28)
             FROM recherche JOIN passages p ON p.id=recherche.rowid
             WHERE recherche MATCH ?"""
    params = [req]
    if chapitre:
        sql += " AND (p.rubrique=? OR p.rubrique LIKE ? OR p.rubrique LIKE ?)"
        params.extend([chapitre,chapitre+" %",chapitre+".%"])
    selection = []
    for n,r,t,body,bm in c.execute(sql,params):
        if exact and (" "+termes[0][0]+" ") not in (" "+body+" "):
            continue
        nb = sum(any((" "+v+" " in " "+body+" " or
                      (len(v)>=5 and " "+v in " "+body)) for v in var) for var in termes)
        if not nb:
            continue
        score = bm*(1+nb/len(termes)) + 3.5*nb
        if repere and re.search(re.escape(saisie)+r"\s*[-–—]",t,re.I):
            score+=100
        if n<17 or n>=503:
            score *= .18
        selection.append((score,n,r,t))
    pages = []
    for _,n,r,t in sorted(selection,reverse=True):
        if n in pages:
            continue
        print(f"\n{etiquette(c,n)} · {r}\n{t}")
        pages.append(n)
        if len(pages)==limite:
            break
    if not pages:
        print("Aucun passage correspondant. Essayer un terme plus court ou le sommaire.")
    return pages


def ouvrir():
    if not BASE.is_file():
        raise SystemExit("Base absente. Restaurer data/froid.sqlite depuis le dépôt du skill.")
    c=sqlite3.connect(BASE.as_uri()+"?mode=ro&immutable=1",uri=True)
    c.row_factory=sqlite3.Row
    if not PDF.is_file():
        return c
    sha = c.execute("SELECT valeur FROM meta WHERE cle='sha256'").fetchone()[0]
    with PDF.open("rb") as f:
        h = hashlib.sha256()
        for bloc in iter(lambda: f.read(1024*1024),b""):
            h.update(bloc)
    if h.hexdigest()!=sha:
        raise SystemExit("Froid.pdf ne correspond pas à l’édition indexée. Citations suspendues.")
    return c


def verifier_index(c):
    if c.execute("PRAGMA integrity_check").fetchone()[0]!="ok" or c.execute("PRAGMA foreign_key_check").fetchone():
        raise SystemExit("Erreur d’intégrité SQLite")
    pages = {n:normaliser(t) for n,t in c.execute("SELECT pdf,texte FROM pages")}
    if set(pages)!=set(range(1,509)):
        raise SystemExit("Pagination incomplète")
    index = {k:t for k,t in c.execute("SELECT rowid,contenu FROM recherche")}
    couvertes = set()
    for k,n,t in c.execute("SELECT id,pdf,texte FROM passages"):
        if index.pop(k,None)!=normaliser(t):
            raise SystemExit(f"Passage {k} mal indexé")
        couvertes.add(n)
    if index or couvertes!={n for n,t in pages.items() if t}:
        raise SystemExit("Couverture de l’index incomplète")
    for code,n,r in c.execute("SELECT * FROM preuves"):
        if normaliser(r) not in pages[n]:
            raise SystemExit(f"Renvoi absent pour {code}, PDF {n}")
    if c.execute("SELECT code FROM pistes EXCEPT SELECT code FROM preuves").fetchone():
        raise SystemExit("Fiche sans source")
    print("Index et renvois conformes au texte extrait.")


def image_page(n):
    """Crée un aperçu temporaire, sans modifier le PDF ni le dossier du skill."""
    import tempfile
    if not PDF.is_file():
        raise SystemExit("Pour le rendu, placer Froid.pdf à côté de SKILL.md ou dans le répertoire courant.")
    try:
        import pymupdf
    except ImportError:
        raise SystemExit("Le rendu d’image nécessite PyMuPDF. Le texte reste disponible via page.")
    with pymupdf.open(PDF) as doc:
        png = doc[n-1].get_pixmap(dpi=200).tobytes("png")
    with tempfile.NamedTemporaryFile(prefix=f"Froid-p{n}-",suffix=".png",delete=False) as out:
        out.write(png)
        print(out.name)


def main():
    sys.stdout.reconfigure(encoding="utf-8")
    a=argparse.ArgumentParser(description=__doc__)
    commandes=a.add_subparsers(dest="action",required=True)
    for cmd in ("diag","cherche"):
        b=commandes.add_parser(cmd,help="Pistes guidées et passages" if cmd=="diag" else "Recherche intégrale")
        b.add_argument("texte",nargs="+")
        b.add_argument("-n",type=int,default=3 if cmd=="diag" else 5,choices=range(1,21),metavar="1..20")
        if cmd=="cherche":
            b.add_argument("--exact",action="store_true",help="Expression contiguë sans accents ni ponctuation")
            b.add_argument("--section",help="Chapitre ou rubrique, par exemple 12.8")
    b=commandes.add_parser("page",help="Lire des pages physiques du PDF")
    b.add_argument("numeros",nargs="+")
    b.add_argument("--livre",action="store_true",help="Utiliser les folios imprimés")
    b.add_argument("--brut",action="store_true")
    commandes.add_parser("fiche",help="Liste des fiches ou preuves détaillées").add_argument("codes",nargs="*")
    commandes.add_parser("sommaire",help="Sommaire, éventuellement limité à un chapitre").add_argument("numero",nargs="?")
    commandes.add_parser("verifie",help="Contrôler le fichier source et la base")
    commandes.add_parser("image",help="Rendre une page PDF dans un PNG temporaire").add_argument(
        "numero",type=int,choices=range(1,509),metavar="1..508")
    opt=a.parse_args()
    c=ouvrir()
    if opt.action=="image":
        image_page(opt.numero)
    elif opt.action=="diag":
        s=" ".join(opt.texte)
        res=classer(c,s)
        if not res:
            print("Pas de fiche identifiée. Vérifier la pertinence des passages avant toute conclusion.")
        for i,(_,fiche) in enumerate(res[:opt.n]):
            fiche_texte(c,fiche,detail=i==0)
        if not res:
            chercher(c,s,min(opt.n,3))
    elif opt.action=="cherche":
        chercher(c," ".join(opt.texte),opt.n,opt.exact,opt.section)
    elif opt.action=="fiche":
        if not opt.codes:
            for code,t in c.execute("SELECT code,titre FROM pistes ORDER BY code"):
                print(code,"·",t)
        for code in opt.codes:
            row=c.execute("SELECT * FROM pistes WHERE code=?",(code,)).fetchone()
            if row is None:
                a.error("Fiche inconnue "+code)
            fiche_texte(c,row,True)
    elif opt.action=="sommaire":
        for no,titre,n in c.execute("SELECT numero,titre,pdf FROM sommaire ORDER BY pdf,rowid"):
            if not opt.numero or no==opt.numero or no.startswith(opt.numero+"."):
                print(f"{no} {titre} · {etiquette(c,n)}")
    elif opt.action=="page":
        col="imprime" if opt.livre else "pdf"
        for no in opt.numeros:
            row=c.execute("SELECT * FROM pages WHERE "+col+"=?",(no.upper(),)).fetchone()
            if row is None:
                a.error("Page inconnue "+no)
            n=row["pdf"]
            print(f"\n{etiquette(c,n)} · {row['chapitre']}")
            if PDF.is_file():
                print(f"{PDF.as_uri()}#page={n}")
            else:
                print("Texte indexé · PDF original non présent")
            print(row["rubriques"])
            print(row["brut" if opt.brut else "texte"] or "Aucun texte extrait.")
    elif opt.action=="verifie":
        print(c.execute("SELECT valeur FROM meta WHERE cle='ouvrage'").fetchone()[0])
        if PDF.is_file():
            print("PDF conforme (SHA-256) ·",PDF)
        else:
            print("PDF original absent · consultation de la base seule")
        verifier_index(c)
        for table in ("pages","sommaire","passages","recherche","pistes","preuves"):
            print(table,c.execute("SELECT count(*) FROM "+table).fetchone()[0])
        print("Pages sans texte",*[r[0] for r in c.execute("SELECT pdf FROM pages WHERE texte=''")])
    c.close()


if __name__=="__main__":
    main()
