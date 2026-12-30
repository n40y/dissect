rule powershell_commande_encodee
{
    strings:
        $ps  = "powershell" nocase ascii wide
        $enc = "-EncodedCommand" nocase ascii wide
    condition:
        uint16(0) == 0x5A4D and all of them
}
