---
name: diagnostic-froid
description: "Guider en français le dépannage d’une installation frigorifique à partir des symptômes, alarmes et mesures. Interroger la base locale de Froid.pdf, poser les questions utiles et citer les pages du manuel. À utiliser aussi pour les recherches dans cet ouvrage et les suites d’un diagnostic en cours."
---

# Diagnostic frigorifique à partir de Froid.pdf

## Conduire l’échange

- En présence d’un danger immédiat signalé (fuite active, alarme gaz, fumée, projection, risque électrique), interrompre la recherche de panne. Prioriser la mise à distance, les consignes d’urgence du site et les secours adaptés. Ne demander aucune inspection sur place. Ne jamais suggérer de neutraliser une sécurité, forcer un redémarrage, ouvrir un circuit ou manipuler la charge. S’en tenir aux informations déjà disponibles et réserver les interventions à un professionnel qualifié.
- Pour chaque nouveau symptôme, lancer `diag` avec une formulation courte. Conserver dans la conversation les observations positives **et négatives**, la chronologie, les mesures, leurs unités et les hypothèses écartées. Réinterroger la base à chaque nouvel indice utile. Ne rien enregistrer sur l’installation dans la base.
- Les fiches servent à orienter. Le classement repose sur les mots employés et peut se tromper sur les négations, le contexte et les sigles. Vérifier ce qui est réellement affirmé. Ne jamais annoncer une cause sur le seul classement.
- Si une précision changerait la suite, poser **une ou deux questions ciblées**, puis attendre la réponse. Expliquer brièvement ce qu’elles départagent. Privilégier la première alarme, le moment du défaut, le type d’installation et ce que montre l’afficheur. Ne pas imposer une liste de relevés. Si une information manque, proposer un autre indice accessible ou décrire les limites.
- Distinguer fonctionnement stabilisé, démarrage, dégivrage et réduction de puissance. Vérifier le point de mesure et le fluide avant d’interpréter une pression ou une surchauffe. Séparer détente directe et régime noyé, condenseur à eau et à air, pompage du détendeur et du centrifuge. Comparer à un régime sain équivalent quand il existe.
- Si le cas est déjà suffisamment décrit, répondre directement. Pour une question documentaire, passer directement à la recherche. Pour un code constructeur absent, demander marque, modèle et libellé complet sans inventer sa signification.

## Interroger la base fournie

Utiliser Python 3.10+ avec SQLite FTS5. La base `data/froid.sqlite` contient les fiches et le texte du livre. Elle fonctionne hors ligne, même sans le PDF. Résoudre `scripts/froid.py` par rapport à ce fichier. Les exemples ci-dessous partent du dossier du skill. Remplacer `python` par `python3` si nécessaire.

```powershell
python -B scripts/froid.py diag "BP basse givre chambre froide"
python -B scripts/froid.py fiche givre bp
python -B scripts/froid.py cherche "encrassement pression condensation" --section 12.8 -n 3
python -B scripts/froid.py cherche "retour huile" -n 4
python -B scripts/froid.py cherche "thermostat de fin de dégivrage" --exact
python -B scripts/froid.py sommaire 16
python -B scripts/froid.py page 463 465
python -B scripts/froid.py page --livre 449
python -B scripts/froid.py image 315
```

- Le PDF original est facultatif. Pour les liens et schémas, le script cherche `Froid.pdf` à côté de `SKILL.md`, puis dans le répertoire courant. Seule la commande `image` nécessite aussi PyMuPDF. Si le PDF manque, donner les deux numéros de page et le titre de la section sans fabriquer de lien. Pour un tableau ou schéma indispensable, demander la page concernée.
- `fiche` sans argument liste les pistes. `diag` montre les questions et extraits de la première piste. `cherche` accepte des correspondances partielles. Si le résultat est vague, essayer séparément le mécanisme et le composant, puis le sommaire. Les chapitres 11, 12, 14, 16 et 18 couvrent notamment diagnostic, composants, architecture, dégivrage et huiles. Tout le texte de l’ouvrage est interrogeable.
- **Lire avec `page` les passages qui justifient la réponse.** Vérifier les pages voisines si une phrase est coupée. `--brut` donne l’extraction initiale. La mise en colonnes peut brouiller les tableaux, les signes et les formules. Pour les nombres ambigus, tableaux, courbes ou schémas, lancer `image N` puis ouvrir le PNG temporaire indiqué avec l’outil de visualisation. Si la vérification est impossible, le signaler et éviter de déduire une valeur.
- `verifie` contrôle la base et, si le PDF est disponible, son empreinte. Si le fichier diffère, suspendre les citations jusqu’à identification de la bonne édition.

## Répondre avec les preuves

Donner la piste la mieux étayée, les indices concordants et la prochaine vérification non intrusive permettant de confirmer ou de départager. Si plusieurs causes subsistent, les hiérarchiser sans fausse certitude. Après une intervention rapportée, demander si le symptôme et les valeurs sont revenus à la normale dans les mêmes conditions avant de conclure.

Associer chaque explication technique à sa source proche. Utiliser le titre ou la section réellement lus, le folio imprimé quand il existe et **le numéro de page PDF**. Quand il existe, reprendre le lien local produit par `page` avec `#page=N` et écrire les numéros en clair pour les lecteurs qui ignorent le lien. Par exemple, *Froid industriel*, § 16.1, p. 449 (Froid.pdf, page PDF 463). Paraphraser et distinguer l’explication de l’ouvrage de l’hypothèse appliquée au cas.

Le manuel de Meunier, Rivet et Terrier (Dunod, 2e édition, 2010) ne couvre pas tous les défauts. Ne pas présenter ses références réglementaires comme actuelles. Les écarts de surchauffe et de sous-refroidissement du § 11.4.3 sont des résiduels propres au refroidisseur étudié, pas des seuils universels. Si aucune page ne permet de trancher, dire précisément ce qui reste inconnu et quel relevé ou document constructeur pourrait aider.
