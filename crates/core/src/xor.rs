//! crates/core/src/xor.rs

pub fn plouf(donnees: &[u8], cle: &[u8]) -> Vec<u8> {
    if cle.is_empty() {
        return Vec::new();
    }

    let mut xor_result: Vec<u8> = Vec::with_capacity(donnees.len());

    for (i, octet) in donnees.iter().enumerate() {
        let value: u8 = octet ^ cle[i % cle.len()];
        xor_result.push(value);
    }

    xor_result
}

pub fn dechiffrer(contenu: &[u8], decalage: usize, taille: usize, cle: &[u8]) -> Option<Vec<u8>> {
    if cle.is_empty() {
        return None;
    }
    let fin = decalage.checked_add(taille)?;
    let zone = contenu.get(decalage..fin)?;

    Some(plouf(zone, cle))
}


#[cfg(test)]
mod tests {
    use super::*;

    /// Tests de la fonction plou().
    #[test]
    fn aller_retour() {
        let secret = plouf(b"hello", b"key");
        assert_eq!(plouf(&secret, b"key"), b"hello");
    }

    #[test]
    fn cle_vide() {
        assert!(plouf(b"hello", b"").is_empty());
    }
    
    /// Test de la fonction dechiffrer().
    #[test]
    fn zone_valide() {
        let contenu = b"abcdef";
        assert_eq!(dechiffrer(contenu, 2, 3, b"k"), Some(plouf(b"cde", b"k")));
    }

    #[test]
    fn hors_du_fichier() {
        let contenu = b"abcdef";
        assert!(dechiffrer(contenu, 100, 3, b"k").is_none());
    }
}













