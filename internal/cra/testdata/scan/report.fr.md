## Analyse CRA

acme-app 2.3.1, cyclonedx : 3 composants.

### Vulnérabilités activement exploitées

- **CVE-2026-0001** (GHSA-aaaa-bbbb-cccc), high: lodash 4.17.20. lodash: command injection in template Corrigée dans 4.17.21. EPSS 0.25.
- **CVE-2026-0002** (GHSA-mmmm-mmmm-mmmm), medium: minimist 1.2.5. Prototype pollution in minimist Corrigée dans 1.2.6.

Liste KEV au 2026-12-06T09:30:00Z.

Liste EUVD au 2026-12-07T12:00:00Z.

### Vulnérabilités par gravité

| critique | élevée | moyenne | faible | autre |
|---|---|---|---|---|
| 1 | 1 | 1 | 1 | 0 |

### Qualité du SBOM

- 1 composants n'ont pas d'URL de paquet ou pas de version, donc n'ont pas pu être rapprochés.
- 1 composants n'ont pas d'URL de paquet.
- 1 composants n'ont pas de fournisseur.

### Liste de contrôle CRA

- **Non vérifiable par une analyse**: Un registre écrit des vulnérabilités de votre produit et des composants qu'il contient, avec les informations de tiers utilisées, tenu avec votre évaluation des risques. Le SBOM liste les composants ; il n'est pas ce registre. (annexe I, partie II, point 1; art. 13(7))
- **Non vérifiable par une analyse**: Un moyen de corriger les vulnérabilités sans délai, en livrant les mises à jour de sécurité séparément des mises à jour de fonctionnalités lorsque c'est techniquement possible. (annexe I, partie II, point 2)
- **Non vérifiable par une analyse**: Un registre des tests de sécurité et des revues réalisés régulièrement. (annexe I, partie II, point 3)
- **Non vérifiable par une analyse**: Des avis publics pour les vulnérabilités corrigées : description, produits touchés, impact, gravité et correction. (annexe I, partie II, point 4)
- **Trouvé**: Une politique de divulgation coordonnée des vulnérabilités. (annexe I, partie II, point 5; art. 13(8))
- **Trouvé en partie**: Une adresse de contact où signaler les vulnérabilités, et un point de contact unique qui permet aux utilisateurs de choisir comment vous joindre. (annexe I, partie II, point 6; art. 13(17))
  - Contact de sécurité trouvé ; le point de contact unique pour les utilisateurs (art. 13(17)) n'est pas vérifiable par une analyse.
- **Non vérifiable par une analyse**: Un moyen sûr de distribuer les mises à jour de sécurité sans délai et gratuitement (sauf accord contraire avec un utilisateur professionnel pour un produit sur mesure), avec des messages d'avis qui indiquent quoi faire. Chaque mise à jour de sécurité reste disponible 10 ans ou jusqu'à la fin de la période d'assistance, la durée la plus longue étant retenue. (annexe I, partie II, points 7, 8; art. 13(9))
- **Lacune**: La preuve que vous livrez le produit sans vulnérabilité exploitable connue. Connue signifie répertoriée dans des bases publiques ou connue de vous. Cela demande de rapprocher et de trier les vulnérabilités, pas seulement un SBOM. (annexe I, partie I, point 2(a))
- **Non vérifiable par une analyse**: Un processus pour signaler aux mainteneurs les vulnérabilités que vous trouvez dans les composants que vous intégrez, et pour partager vos correctifs. (art. 13(6))
- **Non vérifiable par une analyse**: Une période de support déclarée d'au moins cinq ans (plus courte seulement si le produit doit servir moins longtemps), dont le mois et l'année de fin sont affichés au moment de l'achat. (art. 13(8), 13(19))
- **Non vérifiable par une analyse**: Le processus pour signaler les vulnérabilités activement exploitées et les incidents graves par la plateforme unique de signalement, qui transmet chaque signalement en même temps à votre CSIRT national et à l'ENISA : alerte précoce sous 24 heures et notification sous 72 heures après en avoir eu connaissance, et rapport final dans les 14 jours suivant la disponibilité d'une mesure corrective ou d'atténuation (un mois après la notification pour les incidents). (art. 14(1) à 14(7), art. 16)
- **Non vérifiable par une analyse**: Un moyen d'informer les utilisateurs d'une vulnérabilité activement exploitée ou d'un incident grave, dans un format lisible par machine lorsque c'est approprié. (art. 14(8))

### Outils de rapprochement des vulnérabilités

- trivy : exécuté.
- osv-scanner : exécuté.
- CISA KEV : copie récupérée le 2026-12-07T12:00:00Z, âge 0 h.
- ENISA EUVD : copie récupérée le 2026-12-07T12:00:00Z, âge 0 h.
- FIRST EPSS : copie récupérée le 2026-12-07T12:00:00Z, âge 0 h.

### Politique de sécurité

Fichier de politique de sécurité lu depuis docs/SECURITY.md.

Fichier de politique de sécurité lu depuis .well-known/security.txt.

- note: Le fichier a un champ Policy.

Ce rapport ne constitue pas un avis juridique.

Suivez ces résultats et le reste de la liste de contrôle dans Ukemi : https://app.ukemi.dev/login?utm_source=scanctl&utm_campaign=cra
