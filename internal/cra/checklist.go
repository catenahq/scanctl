// SPDX-License-Identifier: Apache-2.0

// Package cra holds the CRA texts and the report an SBOM check produces.
package cra

// Item is a CRA duty an SBOM cannot show. Source is the article or annex point it rests on, written for the cite
// package; EN and FR are its texts.
type Item struct {
	ID     string
	Source string
	EN     string
	FR     string
}

// Text is the text of the item in lang; any language other than "fr" reads as English.
func (i Item) Text(lang string) string {
	if lang == "fr" {
		return i.FR
	}
	return i.EN
}

// Checklist holds the CRA duties an SBOM cannot show, in the order they are listed.
var Checklist = []Item{
	{
		ID:     "vuln_record",
		Source: "CRA Annex I, Part II, point 1; Art 13(7)",
		EN:     "A written record of the vulnerabilities in your product and in the components it contains, with the third-party information you used, kept with your risk assessment. The SBOM lists the components; it is not this record.",
		FR:     "Un registre écrit des vulnérabilités de votre produit et des composants qu'il contient, avec les informations de tiers utilisées, tenu avec votre évaluation des risques. Le SBOM liste les composants ; il n'est pas ce registre.",
	},
	{
		ID:     "remediate",
		Source: "CRA Annex I, Part II, point 2",
		EN:     "A way to fix vulnerabilities without delay, shipping security updates separately from feature updates where technically feasible.",
		FR:     "Un moyen de corriger les vulnérabilités sans délai, en livrant les mises à jour de sécurité séparément des mises à jour de fonctionnalités lorsque c'est techniquement possible.",
	},
	{
		ID:     "security_testing",
		Source: "CRA Annex I, Part II, point 3",
		EN:     "A record of regular security testing and review.",
		FR:     "Un registre des tests de sécurité et des revues réalisés régulièrement.",
	},
	{
		ID:     "advisories",
		Source: "CRA Annex I, Part II, point 4",
		EN:     "Public advisories for fixed vulnerabilities: description, affected products, impact, severity and how to fix.",
		FR:     "Des avis publics pour les vulnérabilités corrigées : description, produits touchés, impact, gravité et correction.",
	},
	{
		ID:     "cvd_policy",
		Source: "CRA Annex I, Part II, point 5; Art 13(8)",
		EN:     "A coordinated vulnerability disclosure policy.",
		FR:     "Une politique de divulgation coordonnée des vulnérabilités.",
	},
	{
		ID:     "contact",
		Source: "CRA Annex I, Part II, point 6; Art 13(17)",
		EN:     "A contact address where people can report vulnerabilities, and a single point of contact that lets users choose how to reach you.",
		FR:     "Une adresse de contact où signaler les vulnérabilités, et un point de contact unique qui permet aux utilisateurs de choisir comment vous joindre.",
	},
	{
		ID:     "secure_updates",
		Source: "CRA Annex I, Part II, points 7, 8; Art 13(9)",
		EN:     "A secure way to distribute security updates without delay and free of charge (unless agreed otherwise with a business user for a tailor-made product), with advisory messages that say what to do. Each security update stays available for 10 years or the rest of the support period, whichever is longer.",
		FR:     "Un moyen sûr de distribuer les mises à jour de sécurité sans délai et gratuitement (sauf accord contraire avec un utilisateur professionnel pour un produit sur mesure), avec des messages d'avis qui indiquent quoi faire. Chaque mise à jour de sécurité reste disponible 10 ans ou jusqu'à la fin de la période d'assistance, la durée la plus longue étant retenue.",
	},
	{
		ID:     "no_known_vulns",
		Source: "CRA Annex I, Part I, point 2(a)",
		EN:     "Evidence that you ship the product without known exploitable vulnerabilities. Known means listed in public databases or known to you. This needs vulnerability matching and triage, not only an SBOM.",
		FR:     "La preuve que vous livrez le produit sans vulnérabilité exploitable connue. Connue signifie répertoriée dans des bases publiques ou connue de vous. Cela demande de rapprocher et de trier les vulnérabilités, pas seulement un SBOM.",
	},
	{
		ID:     "component_reporting",
		Source: "CRA Art 13(6)",
		EN:     "A process to report vulnerabilities you find in the components you integrate to their maintainers, and to share your fixes.",
		FR:     "Un processus pour signaler aux mainteneurs les vulnérabilités que vous trouvez dans les composants que vous intégrez, et pour partager vos correctifs.",
	},
	{
		ID:     "support_period",
		Source: "CRA Art 13(8), 13(19)",
		EN:     "A declared support period of at least five years (shorter only if the product is expected to be used for less), with its end month and year shown at purchase.",
		FR:     "Une période de support déclarée d'au moins cinq ans (plus courte seulement si le produit doit servir moins longtemps), dont le mois et l'année de fin sont affichés au moment de l'achat.",
	},
	{
		ID:     "enisa_reporting",
		Source: "CRA Art 14(1) to 14(7), Art 16",
		EN:     "The process to report actively exploited vulnerabilities and severe incidents through the single reporting platform, which sends each report to your national CSIRT and ENISA together: early warning within 24 hours and notification within 72 hours of becoming aware, and a final report within 14 days after a corrective or mitigating measure is available (one month after the notification for incidents).",
		FR:     "Le processus pour signaler les vulnérabilités activement exploitées et les incidents graves par la plateforme unique de signalement, qui transmet chaque signalement en même temps à votre CSIRT national et à l'ENISA : alerte précoce sous 24 heures et notification sous 72 heures après en avoir eu connaissance, et rapport final dans les 14 jours suivant la disponibilité d'une mesure corrective ou d'atténuation (un mois après la notification pour les incidents).",
	},
	{
		ID:     "user_notice",
		Source: "CRA Art 14(8)",
		EN:     "A way to inform users of an actively exploited vulnerability or a severe incident, in a machine-readable format where appropriate.",
		FR:     "Un moyen d'informer les utilisateurs d'une vulnérabilité activement exploitée ou d'un incident grave, dans un format lisible par machine lorsque c'est approprié.",
	},
}
