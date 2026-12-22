# Resultados das medições no hardware

Resultados das medições do artigo, feitas a partir de 20/12/2026 pelo roteiro de medição (na branch de trabalho, ainda não publicada). O contexto do projeto e as decisões de implementação estão no [relatório de contexto](RELATORIO_CONTEXTO_PROJETO.md).

## Andamento

| Medição | Estado |
|---|---|
| Teste rápido | concluído em 20/12/2026: PASSOU nos 7 itens |
| Rádio, otimizada (3 h `longa` + 30 min `justa`) | concluído em 20/12/2026, das 15h19 às 18h49 (ver seção abaixo) |
| Rádio, referência (3 h) | concluído em 21/12/2026, das 14h58 às 17h58 (ver seção abaixo) |
| Rádio, baseline (3 h, decidido pelo autor) | concluído em 21/12/2026, das 18h35 às 21h35 (ver seção abaixo) |
| Lote sem rádio (ataques, B1, dinamicidade, ablação, vazão) | concluído em 22/12/2026 (ver seções abaixo) |
| Operações do acumulador, vazão da baseline e 2ª rodada de vazão | concluído em 22/12/2026, das 13h56 às 14h50 |
| Dinamicidade com o ESP32 físico | concluído em 22/12/2026, das 16h14 às 16h26: 166 de 166 |
| Energia | não será medida |
| Tabelas finais (`medir finalizar`) | geradas em 22/12/2026: 14 tabelas em CSV e LaTeX, em `C:\artigo\resultados\tabelas`, com os logs brutos ao lado |
| Gráficos | gerados em 22/12/2026 a partir das tabelas: 14 figuras em SVG e PDF, na pasta [graficos](graficos) e na seção [Gráficos](#gráficos). Para refazer: `python scripts/medicao/gerar_graficos.py`, que grava em `C:\artigo\resultados\graficos` |

## Condições

**Montagem:** Pi 3B+ Rev 1.4 ligado por **cabo de rede**, ESP32 na USB do notebook, Wi-Fi do roteador em 2,4 GHz só para o ESP32 acertar o relógio, sala com ar-condicionado em ≈18 °C. Versões: `b634a1d` (referência), `ee5faf4` (otimizada) e `ca66035` (baseline). Distância entre os rádios: **≈1,3 m**, a mesma em todas as sessões de rádio.

**Energia:** não será medida de novo, porque o INA219 não está mais disponível. Os valores do TCC valem só para a versão do TCC.

## Escolha do backend da V02

**Backend da V02 escolhido pelo autor: `ring`** nas sessões da otimizada e da baseline. As sessões `justa` usam o crate `rsa`. V02 isolada no Pi, medianas (67 casos de equivalência com o mesmo veredito):

| Condição | `rsa` | `ring` | Razão |
|---|---|---|---|
| Carga contínua (500 repetições, clock alto) | 2,139 ms | 0,256 ms | 8,4× |
| Pausa de 1 s (30 repetições, patamar do rádio) | 5,092 ms | 0,625 ms | 8,1× |

## Teste rápido

**Teste rápido: PASSOU nos 7 itens.** UDP: 99, 99 e 100 de 100 pacotes aceitos (otimizada, referência e baseline), nenhum rejeitado. Rádio, 5 min, com caches e crate `rsa`: 58 aceitos, 0 rejeitados, 0 perdidos, 0 erros de CRC ou COBS; pacote de 538 B; Δt médio de 1,276 s; verificação média de 3,273 ms (mediana 2,226); V03 a frio de 16,7 ms (só o 1º pacote) e a quente de 0,003 ms; RAM de 2,98 MB. **É amostra de funcionamento, não resultado do artigo.**

## Rádio, versão otimizada

Duas sessões seguidas em 20/12/2026, versão `ee5faf4` (tag `artigo-passo-8`), pelo rádio E49, com um pacote a cada ≈5,12 s (0,20 pacote/s). As duas terminaram sozinhas no tempo previsto. O Pi ficou entre 48 e 51 °C, com `throttled=0x0` no início e no fim, governor `ondemand` e relógio sincronizado. Logs no Pi: `~/artigo/logs/radio_otimizada_longa_20261220_181945.log` e `~/artigo/logs/radio_otimizada_justa_20261220_211948.log`.

| | `longa` | `justa` |
|---|---|---|
| Configuração | padrão: V02 com `ring`, caches da V03, 4 workers | `--workers 1 --no-cache --v02-backend rsa` |
| Duração (1º pacote ao último veredito) | 10.790 s (3 h) | 1.793 s (30 min) |
| Pacotes enviados (pelo contador `Reading`) | 2.108 (#381 a #2488) | 351 (#2490 a #2840) |
| Aceitos | 2.106 (100% dos remontados) | 351 (100%) |
| Rejeitados | 0 | 0 |
| Perdidos no rádio | 2 (#979 e #2091): **PER = 0,095%** | 0: PER = 0% |
| Quadros com erro (CRC / COBS / formato) | 0 / 4 / 0 | 0 / 0 / 0 |
| Tamanho do pacote | 539 B, 2 quadros | 539 B, 2 quadros |
| Δt do timestamp na V01 (média; mediana; máx.) | 1,381 s; 1 s; 2 s | 1,467 s; 1 s; 2 s |
| Verificação V01–V03 (média; mediana; p95; máx.) | 0,675; 0,667; 0,709; 7,448 ms | 21,573; 21,787; 21,872; 22,097 ms |
| Só a V02 (média; mediana; p95) | 0,646; 0,642; 0,683 ms | 5,101; 5,097; 5,128 ms |
| Só a V03 | a frio 7,129 ms (1 pacote); a quente 0,004 ms (2.105) | a frio 16,453 ms (média dos 351); mediana 16,671 ms |
| Espera na fila dos workers (média; p95) | 0,089; 0,096 ms | não se aplica |
| RAM do processo (máx.) | 2,98 MB | 2,91 MB |

**Leitura:**

- **Na configuração padrão, a verificação levou 0,675 ms em média**, contra 21,573 ms na `justa`, que reproduz as condições da referência (32×). A diferença vem da V02 com `ring` (5,10 → 0,65 ms, 7,9×) e do cache da V03 (16,45 → 0,004 ms). Os valores batem com a escolha do backend: a V02 pelo rádio fica perto do caso "pausa de 1 s" (0,625 ms com `ring` e 5,092 ms com `rsa`).
- **Perdas:** os dois pacotes perdidos aparecem como erro de COBS seguido de lacuna na sequência. O pacote #979 perdeu os dois quadros; o #2091 perdeu o 2º quadro e foi descartado pela remontagem 10 s depois. O 1º descarte por tempo do log não é perda: o controlador começou no meio de um pacote. O #2489 caiu na troca entre as duas sessões e também não é perda. No TCC, a perda foi de 0,79%.
- **Tamanho:** 539 B, e não 538 B como no teste rápido, porque o contador `Reading` passou de 255 e ocupa um byte a mais no CBOR.
- **Clock:** com um pacote a cada 5 s, o governor `ondemand` deixou o Pi em 600 MHz em ≈97% do tempo da `longa`. Os tempos acima são, portanto, do uso real pelo rádio, e não do clock máximo.
- A comparação com a referência vem depois da sessão dela, pelos limites da Seção 9 do roteiro.

## Rádio, versão de referência

Uma sessão de 3 h em 21/12/2026, das 14h58 às 17h58, versão `b634a1d` (tag `artigo-referencia-sem-otimizacoes`, a do TCC, com PoE). Pelo rádio E49, a ≈1,3 m, com um pacote a cada ≈6,39 s. Terminou sozinha no tempo previsto. O Pi ficou entre 43 e 49 °C, com `throttled=0x0` no início e no fim, governor `ondemand` e relógio sincronizado. Log no Pi: `~/artigo/logs/radio_referencia_longa_20261221_175801.log`.

| | Referência | Limite do roteiro (Seção 9) | Confere |
|---|---|---|---|
| Duração (1º ao último pacote) | 10.791 s (3 h) | | |
| Pacotes enviados (pelo contador `Reading`) | 1.690 (#32 a #1721) | | |
| Aceitos / rejeitados | 1.668 / 0 (100% dos remontados) | | |
| Perdidos no rádio | 22: **PER = 1,30%** | ≤ 1,5% em 3 h (TCC: 0,79%) | sim |
| Quadros com erro (CRC / COBS / formato) | sem CRC / 22 / 0 | | |
| Tamanho do pacote | 1.352 B, 7 quadros (1.351 B enquanto `Reading` < 256) | 1.352 B | sim |
| Verificação V01–V03 (média; mediana; p95; máx.) | **34,984**; 34,236; 37,738; 38,455 ms | 33,56 ms ± 10% (30,2 a 36,9 ms) | sim |
| Δt do timestamp na V01 (média; mediana) | **2,610 s**; 3 s | 2,59 ± 0,5 s | sim |
| RAM do processo (máx.) | 2,79 MB | | |

**Leitura:**

- **A referência reproduz o TCC.** Verificação, Δt, tamanho e perda caem dentro dos limites da Seção 9 do roteiro, então a montagem atual serve de base para comparar com a otimizada.
- **Perdas:** os 22 pacotes perdidos perderam 1 dos 7 quadros cada e foram descartados pela remontagem após 10 s. O contador `perdidos` da referência mostra 44 porque conta cada perda duas vezes: uma pela lacuna na sequência e outra pelo descarte. O valor certo é 22, pelo contador `Reading`. A otimizada corrigiu essa contagem (O5).
- **As perdas se repetem a cada 47 pacotes, ou ≈300 s:** #445, #492, #539, … #727 e #1477, #1524, … #1712. Parece algo periódico de 5 min no ESP32 ou no ambiente. Com 7 quadros no ar por pacote, a referência fica mais exposta. Na otimizada, com 2 quadros, só 2 pacotes se perderam em 3 h.
- **Clock:** o Pi ficou em 600 MHz em ≈94% do tempo.

## Comparação: referência × otimizada (rádio, 3 h)

| | Referência | Otimizada `justa` | Otimizada `longa` |
|---|---|---|---|
| Verificação média | 34,984 ms | 21,573 ms (1,6× menor) | **0,675 ms (52× menor)** |
| Tamanho do pacote | 1.352 B, 7 quadros | 539 B, 2 quadros | 539 B, 2 quadros (−60%) |
| PER | 1,30% (22 de 1.690) | 0% (30 min) | **0,095% (2 de 2.108)** |
| Δt médio do timestamp | 2,610 s | 1,467 s | 1,381 s |
| Intervalo entre pacotes | ≈6,39 s | ≈5,12 s | ≈5,12 s |
| RAM máxima | 2,79 MB | 2,91 MB | 2,98 MB |

A `justa` isola o ganho do formato do pacote (sem PoE, witness de 256 B, chaves CBOR inteiras), com V02 em `rsa`, sem caches e 1 worker. A `longa` soma o `ring`, os caches da V03 e os workers.

## Rádio, baseline (só assinatura)

Uma sessão de **3 h**, e não de 35 min como no roteiro. O autor decidiu assim porque a banca criticou o tempo curto do teste sem acumulador e pediu a mesma duração do teste com ele. Feita em 21/12/2026, das 18h35 às 21h35, com a versão `ca66035` (tag `artigo-baseline`: só V01 e V02, sem acumulador) e V02 em `ring`. Pelo rádio E49, a ≈1,3 m, com um pacote a cada ≈4,32 s. Terminou sozinha no tempo previsto. O Pi estava a 55,8 °C no início e no fim, com `throttled=0x0`, governor `ondemand` e relógio sincronizado. Log no Pi: `~/artigo/logs/radio_baseline_curta_20261221_213527.log`. O rótulo `curta` do nome vem do script e não indica a duração.

| | Baseline (3 h) | Otimizada `longa` (3 h) |
|---|---|---|
| Duração (1º pacote ao último veredito) | 10.796 s | 10.790 s |
| Pacotes enviados (pelo contador `Reading`) | 2.500 (#7 a #2506) | 2.108 |
| Aceitos / rejeitados | 2.500 / 0 | 2.106 / 0 |
| Perdidos no rádio | **0: PER = 0%** | 2: PER = 0,095% |
| Quadros com erro (CRC / COBS / formato) | 0 / 0 / 0 | 0 / 4 / 0 |
| Tamanho do pacote | 279 B, 1 quadro (277–278 B enquanto `Reading` era pequeno) | 539 B, 2 quadros |
| Verificação (média; mediana; p95; máx.) | **0,655**; 0,665; 0,707; 1,135 ms | 0,675; 0,667; 0,709; 7,448 ms |
| Só a V02 com `ring` (média; mediana) | 0,634; 0,643 ms | 0,646; 0,642 ms |
| Espera na fila (média) | 0,089 ms | 0,089 ms |
| Δt do timestamp na V01 (média; mediana) | 0,811 s; 1 s | 1,381 s; 1 s |
| RAM do processo (máx.) | 2,52 MB | 2,98 MB |

**Leitura:**

- **O acumulador custa ≈0,02 ms por pacote na configuração padrão:** 0,675 ms contra 0,655 ms em média, com mediana quase igual (0,667 × 0,665 ms). Com o cache, a V03 a quente leva 0,004 ms. Só o 1º pacote paga a V03 a frio, de 7,1 ms. Sem cache, ela leva 16,45 ms (sessão `justa`).
- **No pacote, o acumulador custa 260 B e 1 quadro a mais** (539 × 279 B) e ≈0,46 MB de RAM.
- **Sem perdas em 3 h**, contra 2 perdas na otimizada e 22 na referência. Com 1 quadro só, o pacote fica menos tempo no ar. O padrão de perdas a cada 5 min da referência não apareceu aqui.
- O Δt menor (0,81 s) também vem do pacote menor, que leva menos tempo no rádio.

## Lote sem rádio

Feito em 22/12/2026, a partir das 11h14, com pacotes enviados por UDP do notebook (no Wi-Fi) para o Pi (no cabo), sem o ESP32. Pi entre 49 e 57 °C e `throttled=0x0` nos ataques, na B1 e na ablação do lote. **Na vazão, o Pi atingiu o limite de temperatura** (`0x80000` depois dela, 0x0 antes). Esse aviso fica ligado até reiniciar, e por isso aparece também nas rodadas a partir das 12h27, sem indicar limitação naquele momento. Backend da V02: `ring`, menos nas linhas `justa`, que usam o crate `rsa`, 1 worker e nenhum cache.

### Ataques

**Nenhum ataque foi aceito e nenhum pacote legítimo que chegou foi rejeitado.** Em todas as rodadas, os 9.199 pacotes recebidos (de 9.236 enviados) tiveram o veredito e a camada esperados.

| Versão | Rodada (início, 22/12) | Recebidos / enviados | Perdidos na rede | Conferência |
|---|---|---|---|---|
| Referência | 11h14 | 996 / 1.004 | 8 | por alinhamento |
| Referência | 12h28 | 996 / 1.004 | 8 | por alinhamento |
| **Referência** | **12h42** | **1.004 / 1.004** | 0 | pacote a pacote |
| Otimizada | 11h17 | 1.097 / 1.104 | 7 | por alinhamento |
| Otimizada | 12h31 | 1.097 / 1.104 | 7 | por alinhamento |
| Otimizada | 12h39 | 1.103 / 1.104 | 1 | por alinhamento |
| **Otimizada** | **12h50** | **1.098 / 1.104** | 6 | por alinhamento |
| **Otimizada `justa`** | 11h21 | **1.104 / 1.104** | 0 | pacote a pacote |
| **Baseline** | 11h24 | **704 / 704** | 0 | pacote a pacote |

Em negrito, as rodadas que valem para o artigo: a última de cada configuração, que é a que as tabelas usam.

- **Conferência por alinhamento:** o script compara pela posição, e um pacote perdido desloca todos os seguintes, o que gera erros falsos (por exemplo, R2 com 179/200 no resumo da rodada das 12h39). Nessas rodadas, a sequência recebida foi comparada com a esperada admitindo só pacotes ausentes, e bateu por inteiro. O `gerar_tabelas.py` passou a fazer o mesmo e mostra enviados e recebidos. Ele não admite veredito trocado nem mais de 2% de perda; nesses casos, volta a comparar pela posição e avisa.
- **Causa das perdas: não identificada.** Nas cinco rodadas com 6 a 8 perdas, faltou um pacote a cada ≈100 (≈21 s), em posições um pouco diferentes. Dois testes de 60 s às 12h35, um só da rede e outro com o controlador rodando, não perderam nada, nem as rodadas de B1. O problema é intermitente e não depende da versão nem do conteúdo do pacote. O notebook estava no Wi-Fi, o que é uma suspeita, não uma conclusão. Para evitar, usar cabo também no notebook.

Tempo até o veredito, medianas nas rodadas em negrito:

| Camada que decide | Referência | Otimizada `justa` | Otimizada | Baseline |
|---|---|---|---|---|
| Aceito | 22,585 ms | 21,728 ms | 0,647 ms | 0,643 ms |
| V03 aritmética | 23,636 ms | 20,143 ms | 9,995 ms | n/a |
| V03 sintática | 5,188 ms | 5,096 ms | 0,648 ms | n/a |
| V02, assinatura inválida | 5,143 ms | 5,086 ms | 0,639 ms | 0,634 ms |
| V01, timestamp | 0,014 ms | 0,008 ms | 0,009 ms | 0,007 ms |
| V01b, duplicata | 0,026 ms | 0,013 ms | 0,014 ms | 0,013 ms |

**O ataque mais caro para a otimizada é a witness falsa com assinatura válida:** ≈10 ms, porque o cache não evita a exponenciação. São ≈15 vezes o custo de um pacote legítimo.

### Pacotes legítimos (B1)

Três repetições de 100 pacotes por configuração, sempre num controlador novo: **1.200 de 1.200 aceitos.** Tempos sem o 1º pacote de cada repetição:

| Versão | Média | Menor e maior média das repetições | Mediana | Mínimo |
|---|---|---|---|---|
| Referência | 43,38 ms | 32,30 e 58,45 ms | 29,74 ms | 15,96 ms |
| Otimizada `justa` | 19,89 ms | 19,83 e 19,98 ms | 19,87 ms | 9,25 ms |
| Otimizada | **0,63 ms** | 0,63 e 0,64 ms | 0,64 ms | 0,28 ms |
| Baseline | 0,63 ms | 0,63 e 0,64 ms | 0,64 ms | 0,29 ms |

- **A B1 da referência ficou fora dos limites do roteiro:** média de 43,38 ms (limite: 29 a 36) e mínimo de 15,96 ms (limite: 22,59 ± 10%). A média é puxada por 5 pacotes em 300 com pausas longas: quatro de 376 a 400 ms e um de 3.156 ms. Uma causa possível é a gravação do log no cartão SD, que a referência faz de forma síncrona, mas isso não foi verificado. Nenhum valor foi descartado.
- **No artigo, usar a mediana para a referência por UDP**, e a sessão de rádio de 3 h (34,98 ms, dentro dos limites) como comparação principal. As medianas das repetições também variam (16,09, 32,22 e 30,09 ms), o que é compatível com a mudança de clock do governor.

### Ablação da V03: efeito da PoE

600 medições por modo em carga contínua (3 sensores × 200) e 90 com pausa de 1 s. Os três modos deram o mesmo veredito em todos os casos de equivalência: 3 pares legítimos aceitos; 6 pares trocados, 150 witnesses aleatórias e 192 bit flips rejeitados.

| Modo | Contínua, mediana | Ganho | Pausa de 1 s, mediana | Ganho |
|---|---|---|---|---|
| Com PoE (referência) | 12,423 ms | 1,00× | 18,983 ms | 1,00× |
| Direta, a frio (sem PoE) | 7,068 ms | **1,76×** | 13,374 ms | 1,42× |
| Direta, com H(id) em cache | 3,946 ms | **3,15×** | 9,028 ms | 2,10× |

- **Remover a PoE deixou a V03 mais rápida, sem mudar nenhum veredito.** Guardar o H(id) poupa o `hash_to_prime`, que custa de 0,89 a 3,32 ms conforme o ID.
- Com o governor em `performance`, os tempos contínuos são os mesmos (12,424, 7,068 e 3,946 ms).

### Vazão

Maior taxa que o controlador acompanhou sem descartar pacotes, com confirmação de 30 s. Duas rodadas da otimizada e uma da baseline, em 22/12/2026. A 2ª rodada e a da baseline tiveram a temperatura gravada a cada 10 s.

| Configuração | 1ª rodada, 11h41 (pacotes/s) | 2ª rodada, 14h23 (pacotes/s) | Sensores a 1 pacote a cada 4 s (2ª) |
|---|---|---|---|
| Como no TCC: serial, sem cache, log completo (`rsa`) | 102,4 | 110,8 | 443 |
| 1 worker, sem cache | 145,4 | 149,6 | 598 |
| 2 workers, sem cache | 253,3 | 260,6 | 1.042 |
| 4 workers, sem cache | 496,1 | 502,8 | 2.011 |
| 1 worker, com caches | 346,4 | 359,9 | 1.439 |
| 2 workers, com caches | 1.152,2 | 1.196,7 | 4.786 |
| 4 workers, com caches | 1.287,2 | 1.102,8 | 4.411 |
| Baseline, 1 worker | não medida | 1.133,0 (14h06) | 4.532 |
| Baseline, 2 workers | não medida | 1.104,5 (14h06) | 4.417 |
| Baseline, 4 workers | não medida | 1.246,3 (14h06) | 4.985 |

As tabelas do artigo usam a última rodada de cada configuração.

- **A configuração completa atende de 10 a 13 vezes mais pacotes que a serial** (1.102,8 × 110,8 e 1.287,2 × 102,4). O TCC estimava 29,8 pacotes/s e 119 sensores a partir da latência, sem medir.
- **Com caches e 2 ou mais workers, a otimizada chega à mesma faixa da baseline: ≈1.100 a 1.300 pacotes/s.** As diferenças dentro dessa faixa não são conclusivas: de uma rodada para a outra, 4 workers caíram 14% e ficaram abaixo de 2. A busca também testa a taxa em degraus de 5 a 10 pontos percentuais.
- **O teto dessa faixa não é de verificação, e a causa não foi identificada.** Por 10 s, o controlador acompanhou ≈1.650 pacotes/s com 4 workers; por 30 s, descartou pacotes já a 1.243/s na 2ª rodada. A baseline, sem a V03, fez o mesmo.
- Sem cache, a vazão cresce 3,4× de 1 para 4 workers.
- **Temperatura:** na 2ª rodada, o limite esteve ativo (`0x80008`, clock em 1.200 MHz em vez de 1.400) entre 14h28 e 14h33, com máximo de 66,6 °C. Isso atingiu só **2 e 4 workers sem cache**, que podem estar subestimados. As linhas com caches (máximo de 59,6 °C) e a baseline (59,1 °C) não tiveram limitação ativa. Na 1ª rodada, a temperatura não foi gravada, mas o limite também foi atingido.
- A linha "como no TCC" é a versão otimizada com as opções antigas, já sem a PoE. **Não é a versão de referência**, que não teve a vazão medida.
- **Relógio:** o do WSL, que marca o ritmo do envio, andava ≈3,4% mais rápido que o do Pi e o do Windows, que concordam entre si (conferido às 15h53). A taxa enviada foi, por isso, um pouco maior que a pedida. As vazões da tabela usam o relógio do Pi e não são afetadas.
- São limites do controlador por UDP. **No rádio, o limite é o canal:** as sessões tiveram de 0,16 a 0,23 pacote/s com um sensor.

### Operações do acumulador

`dynamic_bench` no Pi em 22/12/2026, das 13h56 às 14h06, com os parâmetros padrão (20 repetições por operação, 5 nas de grupo e 200 na verificação). Clock em 1.400 MHz em todas as amostras, máximo de 58,5 °C e nenhuma limitação ativa. Medianas em ms, com os mesmos itens da Tabela 8 do TCC:

| Operação | N=10 | N=50 | N=100 | N=500 | N=1000 | TCC, N=1000 |
|---|---|---|---|---|---|---|
| Verificação da prova (com PoE) | 10,64 | 11,57 | 13,36 | 11,48 | 11,52 | 11,59 |
| Adição de 1 sensor | 5,85 | 6,04 | 6,12 | 5,84 | 5,68 | 5,67 |
| Prova do sensor novo | 13,61 | 14,66 | 15,19 | 14,08 | 14,82 | 14,94 |
| Remoção de 1 sensor | 9,52 | 9,88 | 10,00 | 9,28 | 9,36 | 9,30 |
| Atualização de 1 witness (adição) | 7,57 | 8,57 | 9,31 | 7,87 | 7,78 | 7,80 |
| Atualização de 1 witness (remoção) | 11,25 | 12,12 | 11,66 | 10,59 | 11,03 | 11,06 |
| Atualização do grupo (adição) | 73,14 | 404,42 | 866,08 | 4.231,81 | 8.191,59 | 8.221,70 |
| Atualização do grupo (remoção) | 101,53 | 612,04 | 1.247,26 | 5.656,86 | 11.411,58 | 11.453,52 |
| Construção do acumulador | 48,89 | 275,42 | 561,91 | 2.689,21 | 5.496,40 | 5.512,46 |

- **Reproduz o TCC:** 44 das 45 medianas ficaram a menos de 2% das da Tabela 8, e a outra, a 3,6%.
- **A verificação não cresce com o grupo:** 10,64 ms com 10 sensores e 11,52 ms com 1.000 (1,08×). O acumulador continua com 531 bytes.
- São as operações da biblioteca, que não foi alterada, e por isso ainda incluem a PoE. O ganho do protocolo otimizado está na ablação da V03.

### Dinamicidade: revogação e adição de sensores

Sensores virtuais, 50 pacotes por cenário: **450 de 450 com o veredito esperado.**

| Cenário | Acumulador | Esperado | Certos | Verificação média |
|---|---|---|---|---|
| F1-A: ESP-42 legítimo | A1 | aceito | 50/50 | 0,85 ms |
| F1-B: ESP-02 legítimo | A1 | aceito | 50/50 | 0,85 ms |
| F3-A: ESP-42 revogado, witness antiga | A2 | rejeitado (V03) | 50/50 | 7,73 ms |
| F3-B: ESP-02, witness desatualizada | A2 | rejeitado (V03) | 50/50 | 7,67 ms |
| F3-C: ESP-02, witness atualizada | A2 | aceito | 50/50 | 0,78 ms |
| F4-A: ESP-99, sensor novo | A3 | aceito | 50/50 | 0,78 ms |
| F4-B: ESP-02, witness atualizada | A3 | aceito | 50/50 | 0,82 ms |
| F4-C: ESP-02, witness desatualizada | A3 | rejeitado (V03) | 50/50 | 7,62 ms |
| F4-D: ESP-42 revogado | A3 | rejeitado (V03) | 50/50 | 8,27 ms |

No lote, esta etapa não chegou a começar: o `dynamic_e2e` exige a glibc 2.39, e o Ubuntu 22.04 do WSL tem uma anterior. Foi refeita às 12h27 com o mesmo binário, dentro da imagem Docker que o compilou.

### Dinamicidade com o ESP32 físico

Repetição, com um ESP32 de verdade, dos cenários da Tabela 5 do TCC em que ele aparece. Feita em 22/12/2026, das 16h14 às 16h26, com a versão otimizada (`ee5faf4`) por UDP e um pacote a cada ≈3,2 s. **166 de 166 pacotes com o veredito e a camada esperados, sem perda na rede.**

| Fase | Sensor | Acumulador | Esperado | Certos | TCC | Verificação média |
|---|---|---|---|---|---|---|
| Controle | ESP-42 | A1 | aceito | 56/56 | 40/40 | 0,95 ms |
| Revogação | ESP-42, revogado | A2 | rejeitado (V03 aritmética) | 55/55 | 40/40 | 9,96 ms |
| Adição | ESP-99, sensor novo | A3 | aceito | 55/55 | 30/30 | 0,92 ms |

- **De A1 para A2, nada mudou no ESP32:** o mesmo firmware continuou enviando, com assinatura válida e chave pública ainda cadastrada. Só o acumulador do controlador foi trocado.
- O ESP-99 é a mesma placa, regravada com a identidade e a witness do sensor novo.
- As médias dos aceitos incluem o 1º pacote, com a V03 a frio (14,7 ms na A1 e 12,2 ms na A3). A quente, a V03 levou 0,004 ms.
- **Rede:** o Wi-Fi do roteador perdia a maior parte dos pacotes naquele local (1 recebido de ≈10 em 32 s, 44% a 70% de perda no ping). As três fases usaram uma rede de 2,4 GHz criada pelo próprio Pi, com o ESP32 na mesma bancada. Isso não altera a verificação.
- Os cenários do ESP-02 (witness atualizada e desatualizada) foram feitos só com sensores virtuais, na seção acima. No TCC, também não usaram o ESP32.
- Pi a ≈53 °C. O `0x80000` vem da vazão, sem limitação ativa. Logs no Pi: `udp_otimizada_fisica-A1_20261222_191414.log`, `..._fisica-A2_20261222_191723.log` e `..._fisica-A3_20261222_192301.log`.

## Processamento no ESP32

Lido dos logs seriais das sessões de rádio. Média por pacote: 180,8 ms na referência, 180,5 ms na otimizada e 180,6 ms na baseline, dentro do limite do roteiro (180 a 198 ms ± 10%). **O acumulador não pesa no processamento do sensor**, porque a witness já vem pronta.

## Gráficos

Cada figura também está em PDF, para o LaTeX. O painel [index.html](graficos/index.html), aberto no navegador depois de baixado, traz a leitura e os números de cada uma.

**Tempo médio de verificação no Pi, pelo rádio** ([PDF](graficos/verificacao_radio.pdf))

![Tempo médio de verificação no Pi, pelo rádio](graficos/verificacao_radio.svg)

**Onde o tempo de verificação é gasto** ([PDF](graficos/etapas_radio.pdf))

![Onde o tempo de verificação é gasto](graficos/etapas_radio.svg)

**Tamanho do pacote no rádio** ([PDF](graficos/tamanho_pacote.pdf))

![Tamanho do pacote no rádio](graficos/tamanho_pacote.svg)

**Atraso médio do pacote pelo rádio** ([PDF](graficos/atraso_radio.pdf))

![Atraso médio do pacote pelo rádio](graficos/atraso_radio.svg)

**Perda de pacotes no rádio** ([PDF](graficos/perda_radio.pdf))

![Perda de pacotes no rádio](graficos/perda_radio.svg)

**Momento das perdas da referência num ciclo de 5 min** ([PDF](graficos/perdas_ciclo.pdf))

![Momento das perdas da referência num ciclo de 5 min](graficos/perdas_ciclo.svg)

**Processamento por pacote no ESP32** ([PDF](graficos/esp32.pdf))

![Processamento por pacote no ESP32](graficos/esp32.svg)

**V02 com o crate rsa e com o ring** ([PDF](graficos/v02_backends.pdf))

![V02 com o crate rsa e com o ring](graficos/v02_backends.svg)

**Efeito de remover a PoE na V03** ([PDF](graficos/ablacao_v03.pdf))

![Efeito de remover a PoE na V03](graficos/ablacao_v03.svg)

**Vazão do controlador nas duas rodadas** ([PDF](graficos/vazao.pdf))

![Vazão do controlador nas duas rodadas](graficos/vazao.svg)

**Resultado da bateria de ataques** ([PDF](graficos/ataques.pdf))

![Resultado da bateria de ataques](graficos/ataques.svg)

**Tempo até o veredito, por camada (escala logarítmica)** ([PDF](graficos/tempo_por_camada.pdf))

![Tempo até o veredito, por camada (escala logarítmica)](graficos/tempo_por_camada.svg)

**Revogação e adição de sensores** ([PDF](graficos/dinamicidade.pdf))

![Revogação e adição de sensores](graficos/dinamicidade.svg)

**Operações do acumulador, de 10 a 1.000 sensores (escala logarítmica)** ([PDF](graficos/operacoes_acumulador.pdf))

![Operações do acumulador, de 10 a 1.000 sensores (escala logarítmica)](graficos/operacoes_acumulador.svg)

## Cuidados descobertos na montagem

- **`throttled=0x80000` é limite de temperatura já atingido desde o boot, e não fonte fraca**, como dizem a mensagem do `pi.sh` e o roteiro. Sem refrigeração, o Pi parado ficava em 57,5 °C, e o 3B+ reduz o clock a partir de ≈60 °C. Com a sala refrigerada, ficou entre 51 e 55 °C no teste rápido, com `0x0`.
- **O ESP32 pode ligar sem acertar o relógio** (`Falha na sincronização NTP`) e enviar mesmo assim, com `Timestamp` pequeno. A V01 rejeitaria todos os pacotes. Conferir `NTP sincronizado!` depois de cada gravação; se falhar, apertar o EN.
- O relógio do Windows estava 1,5 s adiantado. Os scripts recusam mais de 2 s de diferença.
