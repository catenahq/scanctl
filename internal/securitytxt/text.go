// SPDX-License-Identifier: Apache-2.0

package securitytxt

import "strings"

// texts are the texts of the findings by language and finding key. A text with %s takes the name of the field the
// finding is about.
var texts = map[string]map[string]string{
	"en": {
		"html":            "The address answers with an HTML page, not a text file.",
		"signed":          "The file is signed with OpenPGP. The signature is left unchecked; the signed content was checked.",
		"content_type":    "The file is not served as text/plain.",
		"charset":         "The file is not served with charset=utf-8.",
		"syntax":          "This line is neither a field (Name: value) nor a comment.",
		"contact.missing": "The file has no Contact field; at least one is required.",
		"contact.http":    "A Contact web address must use https, not http.",
		"contact.scheme":  "A Contact must be an address with a scheme, such as mailto:, https: or tel:.",
		"contact.other":   "This Contact uses a scheme other than mailto:, https: or tel:; RFC 9116 allows it, but reporters may not know how to use it.",
		"expires.missing": "The file has no Expires field; exactly one is required.",
		"expires.many":    "The file has more than one Expires field; exactly one is allowed.",
		"expires.format":  "The Expires date is not in the RFC 3339 format, for example 2027-06-01T00:00:00Z.",
		"expires.past":    "The Expires date has passed: the file is out of date.",
		"expires.far":     "The Expires date is more than a year away; RFC 9116 recommends less than a year.",
		"languages.many":  "The file has more than one Preferred-Languages field; at most one is allowed.",
		"canonical.other": "No Canonical field names the address the file was read from.",
		"present":         "The file has a %s field.",
		"https":           "The %s value must be an https address (Encryption also takes dns: and openpgp4fpr:).",
		"unknown":         "%s is not a field of RFC 9116; readers ignore it.",
		"other_host":      "After redirects, the file was read from another host than the domain entered.",
		"truncated":       "The file is longer than 64 KiB; only the first 64 KiB were checked.",
	},
	"fr": {
		"html":            "L'adresse répond avec une page HTML, pas un fichier texte.",
		"signed":          "Le fichier est signé avec OpenPGP. La signature n'est pas vérifiée ; le contenu signé a été vérifié.",
		"content_type":    "Le fichier n'est pas servi en text/plain.",
		"charset":         "Le fichier n'est pas servi avec charset=utf-8.",
		"syntax":          "Cette ligne n'est ni un champ (Nom: valeur) ni un commentaire.",
		"contact.missing": "Le fichier n'a pas de champ Contact ; il en faut au moins un.",
		"contact.http":    "Une adresse web de Contact doit utiliser https, pas http.",
		"contact.scheme":  "Un Contact doit être une adresse avec un schéma, par exemple mailto:, https: ou tel:.",
		"contact.other":   "Ce Contact utilise un schéma autre que mailto:, https: ou tel: ; la RFC 9116 le permet, mais les personnes qui signalent ne sauront peut-être pas l'utiliser.",
		"expires.missing": "Le fichier n'a pas de champ Expires ; il en faut exactement un.",
		"expires.many":    "Le fichier a plus d'un champ Expires ; un seul est permis.",
		"expires.format":  "La date Expires n'est pas au format RFC 3339, par exemple 2027-06-01T00:00:00Z.",
		"expires.past":    "La date Expires est passée : le fichier est périmé.",
		"expires.far":     "La date Expires est à plus d'un an ; la RFC 9116 recommande moins d'un an.",
		"languages.many":  "Le fichier a plus d'un champ Preferred-Languages ; un seul au plus est permis.",
		"canonical.other": "Aucun champ Canonical ne nomme l'adresse d'où le fichier a été lu.",
		"present":         "Le fichier a un champ %s.",
		"https":           "La valeur de %s doit être une adresse https (Encryption accepte aussi dns: et openpgp4fpr:).",
		"unknown":         "%s n'est pas un champ de la RFC 9116 ; les lecteurs l'ignorent.",
		"other_host":      "Après les redirections, le fichier a été lu sur un autre hôte que le domaine indiqué.",
		"truncated":       "Le fichier dépasse 64 Kio ; seuls les 64 premiers Kio ont été vérifiés.",
	},
}

// Text is the text of the finding key in lang ("fr" or any other language, which reads as English), or "" for a key
// no finding has. The text of "present", "https" and "unknown" holds a %s for the name of the field.
func Text(lang, key string) string {
	if lang != "fr" {
		lang = "en"
	}
	return texts[lang][key]
}

// Describe is the text of a finding in lang with the name of its field filled in.
func Describe(lang string, f Finding) string {
	return strings.ReplaceAll(Text(lang, f.Key), "%s", f.Field)
}
