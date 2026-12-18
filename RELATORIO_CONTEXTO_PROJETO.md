# Relatório de contexto: projeto accumulatorGSIPP (TCC)

Escrito em 17/12/2026 a partir das branches do repositório e de um chat antigo (13–14/12/2026, "Gráficos a partir de tabelas no Overleaf"). Nada foi alterado no código ao escrever este relatório. Restrição combinada: não alterar a biblioteca do acumulador (`src/`); otimizações só no código de protocolo (`interfaceCBOR/`, `SnifferESP/`, `attack_tests.py`, `src/bin/`).

## 1. O que é o projeto

TCC sobre autenticação de sensores em ITS (Sistemas Inteligentes de Transporte), arquitetura "GSIPP". O texto do TCC está em LaTeX no Overleaf.

- **Sensor:** ESP32 (Arduino/PlatformIO). Assina `"{id}|{ts}|{reading}"` com RSA-2048 (PKCS#1 v1.5 + SHA-256, mbedTLS, ≈198 ms) e envia um pacote CBOR com a MembershipProof embutida na flash.
- **Controlador:** Raspberry Pi 3B+ (Cortex-A53, 600–1400 MHz, governor `ondemand`), binário Rust cross-compilado com `cross` (aarch64).
- **Enlace:** rádio EBYTE E49-400T20D (433 MHz, UART 115200). **O buffer do rádio aceita no máximo 500 B por quadro**, então é preciso fragmentar (o usuário confirmou no datasheet; citar como `ebyte_e49` no TCC). Também há versões por Wi-Fi/UDP.
- **Acumulador:** fork da biblioteca Cambrian `accumulator` (Rust, grupo RSA-2048 com o módulo do desafio RSA, sem trapdoor). `hash_to_prime` = Blake2b + BPSW → primo de 256 bits.

### Verificações no controlador (ordem)
C00 decode do CBOR externo → V01 janela de timestamp (5 s) → V01b deduplicação (id, ts, reading) → V02 RSA-2048 (chave pública por ID num HashMap) → V03a sintática (desserializa a MembershipProof) → V03b aritmética (`acc.verify_membership`).

## 2. Branches (começar pela `main`; a `master` é só a biblioteca original)

| Branch | Base | Conteúdo |
|---|---|---|
| `master` | upstream | Biblioteca do acumulador original (cambrian). Não avaliar. |
| `main` (0483609) | master | Serde na biblioteca (`src/util.rs::serde_integer` grava inteiros como **texto hex**), `interfaceCBOR/main.rs` (bin `udp_controller`, UDP:4242), `SnifferESP/` (setup.rs gera `accumulator.dat` e `proofs/*.proof`; firmware `esp32_sensor.ino`; scripts), `attack_tests.py` (B1, S1–S5, R1–R2, D1–D2). |
| `comunicacao-radio` (4c9d41b) | 5d98d9d (antes da main atual) | Firmware envia via Serial2 → E49; fragmentos de **200 B**, cabeçalho de 5 B `[sensor_num][pkt_id][total][idx][len u8]`, COBS, `0x00` antes e depois de cada fragmento, preâmbulo `FF FF FF FF 00`, espera AUX HIGH ≥10 ms + `delay(50)` por fragmento. Receptor Rust lê `/dev/serial0`, decodifica COBS, remonta por (sensor, pkt_id) com timeout de 10 s e no máximo 8 pacotes simultâneos. Wi-Fi só para NTP. |
| `baseline-radio-signature-only` (70d3a2b) | comunicacao-radio | Ablação sem campo 5 (só assinatura); fragmentos de **400 B** com `len` u16 (cabeçalho de 6 B). Contém `RELATORIO_ACUMULADOR_vs_ASSINATURA.md`. |
| `experimento-dinamicidade` (61f37a6) | main | `src/bin/dynamic_{bench,tmc,e2e}.rs`, flags `--acc/--pubkey/--bind/--max-packets` no controlador, `gen_sensor_identity.py`, cross-build, `logs_dinamicidade/RELATORIO_DINAMICIDADE.md`. Pequenos ajustes em `src/uint.rs` e no Cargo (rug só `integer`). Teste em Wi-Fi/UDP com Pi + ESP32. |

## 3. Resultados já medidos (usar no TCC)

- Pacote completo: **1.351 B** (proof 1.064 B = 78,8%); baseline 282 B. Rádio: 7 quadros contra 1.
- Verificação no Pi (rádio): completo 33,6 ms, baseline 5,3 ms; a V03 custa ≈28 ms. Com o clock máximo: V03 ≈11 ms, pacote ≈13,6 ms. Com o clock mínimo: ≈31 ms (proof de 551 B) e ≈38–42 ms (proof de 1064 B). Efeito de DVFS.
- Primitivas no Pi: `hash_to_prime` ≈1,85 ms (mediana), exponenciação 2048×256 bits ≈3,04 ms. **O decode do hex custa só ≈0,07 ms**: o hex pesa no rádio, não na CPU.
- Latência (Δ do timestamp): 2,59 s no completo, 0,72 s no baseline (≈1,75 ms por byte a mais). Período real de envio no ESP: 6,40 s contra 4,35 s.
- PER: 0,79% (2/253) contra 0% (0/401), p = 0,15. As duas perdas vieram de fragmento truncado que gerou erro de COBS.
- RSS: 2,86 MB contra 2,41 MB. `accumulator.dat` = 531 B, constante em N.
- Dinamicidade: revogação 40/40 rejeitados na V03, adição (ESP-99) 30/30 aceitos, verify O(1) em N (10,8 → 11,6 ms de N=10 a 1000).

## 4. Anatomia da proof e por que ela é grande

`MembershipProof` = `{"witness": {"phantom": null, "value": <hex 512 chars>}, "proof": {"Q": <hex>}}`.
- Cada inteiro de 2048 bits vira **texto hex de 512 B** (`0x79 0x0200`) em vez de 256 B binários. Isso vem de `serde_integer` em `src/util.rs` (`to_string_radix(16)`).
- `Q` da PoE de Wesolowski = w^⌊H(id)/ℓ⌋. Como H(id) e ℓ são primos de ~256 bits, o quociente é pequeno. Nos IDs atuais ele é 0 (Q = "1", proof de 551 B: ESP-01, ESP-02, ESP-99) ou 1 (**Q = w, a witness repetida**, proof de 1.064 B: ESP-42).
- **A PoE não traz ganho aqui.** Ela serve para não calcular base^x com x enorme (lotes). Com x de 256 bits, a verificação da PoE (2 `hash_to_prime` + 2 exponenciações) custa **mais** do que verificar direto w^H(id) ≟ A (1 `hash_to_prime` + 1 exponenciação). Além disso, o verificador consegue recalcular Q sozinho.

## 5. Otimizações avaliadas (sem alterar a biblioteca)

Tamanhos calculados com exatidão. Os quadros consideram cabeçalho de 5–6 B, COBS e os dois `0x00`. O limite do E49 é 500 B, então o fragmento útil máximo é ≈480 B.

| Variante do campo 5 | Proof | Pacote | Quadros 200/400/480 | Δt estimado |
|---|---|---|---|---|
| Atual, hex, Q = w (ESP-42) | 1.064 | 1.351 | 7 / 4 / 3 | 2,6 s (medido) |
| A: mesma estrutura, inteiros em binário (Q = w) | 552 | ≈839 | 5 / 3 / 2 | ≈1,7 s |
| A: idem (Q = 1) | 295 | ≈582 | 3 / 2 / 2 | — |
| B1: witness‖Q crus | 512 | ≈799 | 4 / 2 / 2 | — |
| **B2: só a witness crua, 256 B (recomendado)** | **256** | **≈543** | 3 / **2** / **2** | **≈1,2 s** |
| Baseline | — | 282 | 2 / 1 / 1 | 0,72 s (medido) |
| ECDSA P-256 + witness 256 B | 256 | ≈350 | — / 1 / 1 | — |

**Correção para o TCC:** o texto atual diz "prova ≈540 B, pacote ≈820 B" para a codificação binária. O valor exato, mantendo a estrutura, é **prova de 552 B e pacote de ≈839 B**. Com a B2, o pacote fica em ≈543 B.

### O1 (maior ganho): enviar só a witness em binário fixo de 256 B e verificar w^H(id) ≡ A direto
- **Tamanho:** 1.351 → 543 B (−60%). Quadros: 7 → 2 (com fragmento de 400–480 B). Latência estimada ≈−1,4 s. Menor exposição a PER.
- **CPU no Pi:** V03 ≈ 1 `hash_to_prime` + 1 exponenciação ≈ 4,9 ms, contra ≈9,8–11 ms hoje (no clock máximo). Com o primo H(id) em cache por sensor, ≈3 ms.
- **Segurança:** igual ou melhor. A checagem direta é a definição de pertencimento no acumulador RSA (hipótese Strong RSA). A PoE acrescenta hipóteses (adaptive root, Fiat-Shamir) e nenhuma garantia nova quando o verificador calcula a exponenciação. A V03 continua ligada a H(id), e a revogação continua valendo (a witness antiga não satisfaz o novo A). Validação sintática: tamanho == 256 e 0 < w < N.
- **Sem tocar na biblioteca:** tudo é API pública: `accumulator::hash::hash_to_prime`, `group::{Group, ElemFrom, Rsa2048}`, `util::TypeRep` (`Rsa2048::rep()` = N), `Rsa2048::elem(Integer)`, `Rsa2048::exp`. Ler A do `accumulator.dat` via `serde_cbor::Value` (campo "value" em hex) → `Rsa2048::elem`. Usar `hash_to_prime(&id_string)` com `String`, como a biblioteca faz. Alternativa mais simples: montar um `Accumulator` a partir da witness via `serde_cbor::Value` e testar `w_acc.add(&[id]) == acc`.
- **Arquivos a mudar:** `interfaceCBOR/main.rs` (V03), `SnifferESP/src/setup.rs` (emitir a witness em .bin de 256 B, big-endian, com zeros à esquerda), `convert_proof_to_array.py`, `gen_sensor_identity.py` e `dynamic_tmc.rs` (artefatos), `attack_tests.py` (S1 = 256 B aleatórios, S2 = vazio → sintática, S3 = bit flip, S5 = witness do ESP-02), firmware (array de 256 B).
- Impacto no TCC: as figuras e tabelas de tamanho e tempo da V03 mudam. Explicar por que a PoE foi removida. A biblioteca e a API dinâmica (add, delete, update_witness) ficam iguais.

### O2: alternativas se quiser manter a MembershipProof/PoE
- **A-protocolo:** transcodificar no protocolo (ESP guarda a proof com inteiros em binário; o Pi troca Bytes→texto hex num `serde_cbor::Value` e chama `from_value::<MembershipProof>`). Pacote de ≈839 B (pior caso), V03 igual à de hoje.
- **A-biblioteca:** trocar `serde_integer` para bytes (`to_digits(Order::Msf)`). São 10 linhas, mas **ficam em `src/util.rs`, ou seja, alteram a biblioteca** (o usuário não quer). Também mudaria `accumulator.dat` e todos os `.proof`.

### O3: fragmentos maiores
Hoje são 200 B com `len` u8. Adotar o cabeçalho da baseline (`len` u16, 6 B) e FRAG_SIZE entre 400 e 480 (≤500 B no fio: 480 + 6 + 2 COBS + 2 delimitadores = 490). Sozinho, já leva o pacote atual de 7 para 3–4 quadros. Cada quadro a menos economiza a espera do AUX + `delay(50)` + o overhead do rádio (≈0,3 s por quadro medido). Sem efeito na segurança.

### O4: caches no controlador (sem perda de segurança)
- Cache de H(id) por ID (`hash_to_prime` é determinístico): −1,85 ms por pacote.
- Cache "(id, witness bytes) já verificada contra o A atual". Se os bytes forem iguais, a V03 sai por memcmp (µs). **Esvaziar ao trocar o acumulador.** É equivalente porque a verificação é determinística. No TCC, reportar a V03 a frio e a quente.

### O5: fixar o governor do Pi em `performance`
Tira o patamar lento: ≈2,3× mais rápido com tráfego esparso. É configuração, não código. Opcional: `isolcpus`.

### O6: integridade do enlace (não é segurança, é diagnóstico)
Sem CRC, um fragmento corrompido vira rejeição na V02/V03 e "polui" as métricas de ataque (o truncamento de 154 B já aconteceu). Adicionar CRC-16 por fragmento (no lugar do `len`, que é redundante com o COBS) ou CRC-32 por pacote. Verificar se o E49 já tem CRC no ar.

### O7: robustez da remontagem
Conferir se `total_frags` é igual em todos os fragmentos do mesmo (sensor, pkt_id). O `or_insert` mantém o primeiro fragmento duplicado, então um injetor pode envenenar a remontagem. O resultado é só negação de serviço, porque o pacote falha na V02/V03 e nunca é aceito indevidamente.

### O8: custo fora da criptografia no Pi
`println!` por fragmento e por pacote, e `sysinfo.refresh_process` em todo pacote. Usar nível de log ou `BufWriter`, e medir a RAM a cada N pacotes. Isso não entra no tempo medido, mas limita a vazão.

### O9: V02 mais rápida (medir antes)
O crate `rsa` 0.9 é puro Rust e lento em ARM. `ring` ou `aws-lc-rs` verificam PKCS#1 v1.5/SHA-256 bem mais rápido, com a mesma segurança. Muda dependência só no protocolo.

### O10: ajustes pequenos no CBOR
Chaves inteiras 1–5 no lugar de "1"–"5" economizam 5 B. Marginal.

### Trade-offs (mudam o desenho; decisão do usuário)
- **ECDSA P-256 no lugar de RSA-2048** na assinatura: 256 → 64 B, pacote de ≈350 B, **cabe em 1 quadro**. Segurança de ~128 bits contra ~112 bits (melhor). Assinatura bem mais rápida no ESP32. Mas troca o esquema descrito no TCC.
- **Proof só a cada N pacotes** (ou só na primeira vez / após troca do acumulador), usando o cache da O4. A segurança se mantém se o cache for esvaziado a cada novo A. O custo é disponibilidade: após uma atualização, pacotes sem proof são rejeitados até a próxima proof. Muda a narrativa de "toda mensagem carrega a credencial".
- Paralelizar a verificação nos 4 núcleos: só necessário em escala.

## 6. Outras observações
- A chave privada RSA de teste e o `wifi_config.h` (SSID/senha do hotspot) estão versionados no GitHub (`CarlosEduardo254/accumulatorGSIPP`). Se o repositório for público, trocar antes de publicar.
- O piso de tamanho com acumulador RSA é ≈256 B de witness por pacote, e não dá para comprimir (dados pseudoaleatórios). Assinatura RSA (256 B) + witness (256 B) > 480 B, então com RSA-2048 o mínimo são **2 quadros**. Para 1 quadro, só com assinatura menor.
- No relatório comparativo da baseline ficaram pendentes: medir o processamento no ESP do completo, repetir o completo com FRAG_SIZE=400 e medir energia.
