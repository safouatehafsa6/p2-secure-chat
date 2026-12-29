# Preuves : capture du trafic (capture_tls.pcapng)

## 1. Recherche du message envoyé

```powershell
Select-String -Path results\capture_tls.pcapng -Pattern "message secret" -SimpleMatch -Encoding ascii
```

Résultat : aucune occurrence.

![Recherche de message secret](recherche_message_secret.png)

## 2. Recherche témoin

```powershell
Select-String -Path results\capture_tls.pcapng -Pattern "localhost" -SimpleMatch -Encoding ascii -Quiet
```

Résultat : `True`. La méthode de recherche trouve bien un texte présent en clair (le SNI du Client Hello).

![Recherche témoin localhost](recherche_temoin_localhost.png)

## 3. Négociation TLS 1.3

Filtre Wireshark : `tcp.port == 8443 && tls.handshake`

![Client Hello et Server Hello](negociation_tls13.png)

## Conclusion

TLS 1.3 protège le canal et le texte « message secret » n'apparaît pas dans la capture. Le chiffrement de bout en bout se prouve séparément, par le contenu stocké sur le serveur.
