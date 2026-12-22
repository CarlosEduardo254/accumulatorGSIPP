# O projeto explicado, para a escrita do artigo

Este documento explica o que o sistema faz, o que foi implementado depois do TCC e como cada teste foi feito. Ele não traz resultados: os números medidos estão em [RESULTADOS_MEDICOES.md](RESULTADOS_MEDICOES.md). Os únicos números daqui são de projeto (tamanhos, limites, repetições).

> O código descrito aqui (versão otimizada, baseline e scripts de medição) ainda não está publicado neste repositório. Os arquivos de mesmo nome nesta branch são de uma versão anterior.

**Sumário**

1. [A ideia em uma página](#1-a-ideia-em-uma-página)
2. [Os três papéis](#2-os-três-papéis)
3. [O acumulador, sem mistério](#3-o-acumulador-sem-mistério)
4. [O caminho de um pacote](#4-o-caminho-de-um-pacote)
5. [As três versões comparadas](#5-as-três-versões-comparadas)
6. [O que foi implementado depois do TCC](#6-o-que-foi-implementado-depois-do-tcc)
7. [Por que o Docker foi usado](#7-por-que-o-docker-foi-usado)
8. [Como as medições foram organizadas](#8-como-as-medições-foram-organizadas)
9. [Os testes, um por um](#9-os-testes-um-por-um)
10. [Das medições às tabelas](#10-das-medições-às-tabelas)
11. [Cuidados ao escrever](#11-cuidados-ao-escrever)
12. [O que aproveitar do TCC e o que mudar](#12-o-que-aproveitar-do-tcc-e-o-que-mudar)
13. [Glossário](#13-glossário)

---

## 1. A ideia em uma página

**O problema.** Sensores de trânsito mandam leituras por rádio para o controlador de um semáforo. Quem estiver por perto pode transmitir na mesma frequência e tentar:

- **spoofing**: inventar leituras, fingindo ser um sensor;
- **replay**: gravar um pacote verdadeiro e retransmiti-lo depois.

**A resposta do projeto.** Todo pacote leva duas credenciais, e cada uma responde a uma pergunta:

| Pergunta | Quem responde |
|---|---|
| Este pacote foi feito por este sensor e não foi alterado? | Assinatura digital RSA-2048 |
| Este sensor está autorizado **agora**? | Witness do acumulador RSA |
| Este pacote é recente e inédito? | Timestamp e memória de pacotes já aceitos |

A segunda pergunta é a contribuição do trabalho. O controlador guarda **um único valor**, o acumulador, que representa todos os sensores autorizados. Para revogar um sensor, troca-se esse valor. O tamanho dele não depende do número de sensores.

**O que o artigo acrescenta ao TCC.** O TCC mostrou que o esquema funciona, mas com pacote grande, sete quadros de rádio por leitura e verificação em um só núcleo. A versão do artigo mantém os mesmos esquemas criptográficos (assinatura RSA-2048 e acumulador RSA-2048) e muda a forma como a prova é transmitida e verificada. Depois, mede as duas versões e uma terceira, sem acumulador, no mesmo hardware.

---

## 2. Os três papéis

```text
   TMC (computador, offline)
   gera o acumulador A, as chaves e uma witness por sensor
        │                                    │
        │ por USB: chave privada e witness   │ acumulador A e chaves públicas
        ▼                                    ▼
   SENSOR (ESP32)  ───── rádio 433 MHz ─────▶  CONTROLADOR (Raspberry Pi 3B+)
   assina e transmite                          verifica e aceita ou rejeita
```

| Papel | Hardware | O que faz | O que guarda |
|---|---|---|---|
| **TMC** (central de gerenciamento) | computador | cria o grupo, adiciona e revoga sensores, recalcula as witnesses | a lista de sensores e as witnesses |
| **Sensor** | ESP32 + rádio EBYTE E49-400T20D | acerta o relógio, assina a leitura, monta e envia o pacote | a própria chave privada e a própria witness |
| **Controlador** | Raspberry Pi 3B+ + outro E49 | faz todas as verificações | o acumulador e as chaves públicas |

Pontos que costumam gerar dúvida:

- **O sensor não calcula nada do acumulador.** A witness vem pronta da central e é só copiada para dentro do pacote. O trabalho criptográfico do ESP32 é a assinatura.
- **O Wi-Fi do ESP32, na versão de rádio, só serve para acertar o relógio** (NTP) ao ligar. Depois ele é desligado.
- **A leitura do sensor é um contador** (1, 2, 3...), e não um dado de tráfego real. Isso ajuda a medição, porque um salto na sequência revela um pacote perdido.
- **O rádio aceita no máximo 500 bytes por quadro.** Esse limite explica boa parte das decisões do projeto.

---

## 3. O acumulador, sem mistério

### 3.1 A construção

O grupo é o dos inteiros módulo **N**, com 2048 bits. O N usado é o do desafio público RSA-2048, cuja fatoração ninguém conhece. Por isso não existe um "segredo mestre": nem a central tem um atalho para fabricar provas.

1. O ID de cada sensor vira um **número primo** de 256 bits. Essa função se chama `hash_to_prime`, e aqui o resultado é escrito H(id).
2. O **acumulador** é o gerador g elevado a todos os primos: `A = g^(H(id₁) · H(id₂) · ... · H(idₙ)) mod N`.
3. A **witness** de um sensor é a mesma conta **sem o primo dele**: `wᵢ = g^(produto dos outros) mod N`.

### 3.2 A verificação

Se a witness é "tudo menos eu", basta colocar "eu" de volta:

> **w^H(id) mod N = A**

É essa a conta que o controlador faz. Ela custa um `hash_to_prime` e uma exponenciação, tanto para 10 quanto para 1.000 sensores, porque o expoente é sempre um único primo de 256 bits.

**Por que não dá para falsificar.** Um sensor fora do grupo precisaria achar um w com w^H(id) = A, ou seja, extrair uma raiz módulo N sem conhecer os fatores de N. Isso é inviável sob a hipótese *Strong RSA*.

### 3.3 Entrada e saída de sensores

| Evento | O que muda no acumulador | O que muda para quem fica |
|---|---|---|
| **Adição** | A ganha mais um primo no expoente | toda witness antiga deixa de valer e precisa ser atualizada |
| **Revogação** | A perde o primo do revogado | idem; a witness do revogado não satisfaz o novo A |

Atenção à última coluna, porque ela é o **custo** do esquema. O controlador troca um único valor, mas a central precisa recalcular a witness de todos os que continuam no grupo e gravá-las nos sensores (hoje, por USB).

### 3.4 O que era a PoE, que foi removida

O TCC enviava, junto da witness, uma **PoE** (*Proof of Exponentiation*, de Wesolowski). Ela é uma prova de que uma exponenciação foi feita corretamente e serve para poupar o verificador de refazer uma conta com **expoente muito grande**. Aqui o expoente é pequeno, e conferir a prova dá mais trabalho do que fazer a conta. A Seção 6.2 traz o argumento completo.

---

## 4. O caminho de um pacote

### 4.1 No sensor

1. Lê o relógio (`timestamp`, em segundos) e incrementa o contador (`reading`).
2. Assina o texto `"{id}|{timestamp}|{reading}"` com RSA-2048 (PKCS#1 v1.5, SHA-256). As barras evitam ambiguidade: sem elas, "1" + "23" e "12" + "3" dariam o mesmo texto.
3. Monta o pacote em CBOR, um formato binário parecido com JSON:

| Campo | Conteúdo | Tamanho |
|---|---|---|
| 1 | ID do sensor, ex.: `"ESP-42"` | poucos bytes |
| 2 | timestamp | poucos bytes |
| 3 | leitura (contador) | poucos bytes |
| 4 | assinatura RSA-2048 | 256 B |
| 5 | witness | 256 B |

O total é de 537 a 539 B, conforme o tamanho do contador.

4. Divide o pacote em fragmentos de até 480 B, o que dá **2 quadros**, e transmite. Entre um quadro e outro, espera o módulo de rádio avisar que está livre (pino AUX).

**O quadro de rádio.** Cada fragmento viaja assim:

```text
0x00 | COBS( sensor · nº do pacote · total de fragmentos · índice · CRC-16 · dados ) | 0x00
```

- **COBS** é uma codificação que elimina os bytes zero de dentro do quadro. Assim, `0x00` só aparece como separador, e o receptor sempre sabe onde um quadro começa.
- **CRC-16** detecta corrupção acidental. **Não é segurança**: um atacante também sabe calcular um CRC. A segurança está na assinatura e na witness.

### 4.2 No controlador

O Pi remonta os fragmentos e aplica as verificações **da mais barata para a mais cara, parando na primeira falha** (*fail-fast*). Assim, lixo e replays são descartados antes de qualquer conta de criptografia.

| Ordem | Nome | O que confere | O que barra |
|---|---|---|---|
| 1 | **C00** | o CBOR está bem formado, com os cinco campos e os tipos certos | lixo, pacotes truncados |
| 2 | **V01** | o timestamp difere do relógio do Pi em no máximo 5 s | replay antigo |
| 3 | **V01b** | o mesmo (id, timestamp, leitura) ainda não foi aceito nessa janela | replay imediato |
| 4 | **V02** | a assinatura confere com a chave pública daquele ID | quem não tem a chave do sensor |
| 5 | **V03 sintática** | a witness tem 256 B e 0 < w ≤ N/2 | witness vazia ou malformada |
| 6 | **V03 aritmética** | w^H(id) = A | sensor revogado, witness falsa ou de outro sensor |

**Por que exigir w ≤ N/2?** A biblioteca trata w e N − w como o mesmo elemento, então as duas passariam na conta. Exigir a menor faz cada witness ter **uma única** forma válida. Aceitar as duas não seria uma brecha, mas atrapalharia o cache, que compara bytes.

**Onde está no código:** a pasta `interfaceCBOR` tem um arquivo por assunto. `pipeline.rs` faz a sequência de verificações; `packet.rs`, o formato; `signature.rs`, a V02; `witness.rs` e `membership.rs`, a V03 e os caches; `engine.rs`, o paralelismo; `radio.rs`, a remontagem. O firmware é o `esp32_sensor.ino`.

---

## 5. As três versões comparadas

Todas as comparações do artigo são entre três versões, cada uma congelada numa *tag* do Git, que é um marcador fixo de um ponto do histórico.

| | **Referência** | **Otimizada** | **Baseline** |
|---|---|---|---|
| O que é | o protocolo do TCC | a versão do artigo | só assinatura, **sem acumulador** |
| Para que serve | o "antes" | o "depois" | mostra quanto custa ter o acumulador |
| Verificações | todas, com PoE | todas, sem PoE | C00, V01, V01b e V02 |
| Pacote | ≈1.352 B, 7 quadros | ≈539 B, 2 quadros | ≈279 B, 1 quadro |
| Fragmento | 200 B | 480 B | 480 B |
| Tag | `artigo-referencia-sem-otimizacoes` | `artigo-passo-8` | `artigo-baseline` |
| Commit | `b634a1d` | `ee5faf4` | `ca66035` |

**Por que medir a referência de novo, se o TCC já tinha números?** O computador em que o TCC foi compilado não existe mais, e as versões exatas das dependências se perderam. Comparar números antigos com um programa compilado em outro ambiente misturaria duas mudanças: a do protocolo e a do compilador. Por isso o protocolo do TCC foi recompilado no ambiente novo e medido no mesmo Pi, com os mesmos rádios.

**Por que a baseline foi refeita?** Pelo mesmo motivo. Ela usa o mesmo controlador, os mesmos fragmentos e o mesmo backend de assinatura da otimizada. A diferença entre as duas é ter ou não o campo 5 e a V03.

### 5.1 As configurações `longa` e `justa`

A versão otimizada tem dois tipos de melhoria: no **formato** (pacote menor, sem PoE) e no **controlador** (caches, vários núcleos, biblioteca de assinatura mais rápida). Para não atribuir a um o mérito do outro, ela foi medida de duas formas:

| | `longa` | `justa` |
|---|---|---|
| Núcleos para V02 e V03 | 4 | 1 |
| Caches da V03 | ligados | desligados |
| Biblioteca da V02 | `ring` | `rsa`, a do TCC |
| Pergunta que responde | quanto o sistema completo melhora? | quanto melhora **só** por mudar o formato e tirar a PoE? |

- referência × `justa` isola, com a ressalva da Seção 11.2, o efeito do protocolo;
- `justa` × `longa` mostra o efeito da engenharia do controlador;
- `longa` × baseline mostra o custo que sobra por ter o acumulador.

---

## 6. O que foi implementado depois do TCC

A biblioteca do acumulador (pasta `src/`, um *fork* da Cambrian) **não foi alterada** em relação à versão da branch `main`, a do TCC. Tudo mudou no código do protocolo.

### 6.1 Visão geral

| Passo | O que mudou | Problema que resolvia |
|---|---|---|
| 0 | Junção das branches e ambiente de compilação fixo | três códigos separados e builds não reproduzíveis |
| 1 | Programa que compara a V03 com e sem PoE | faltava evidência para remover a PoE |
| 2 | Remoção da PoE, witness em binário, chaves CBOR inteiras | pacote grande e conta desnecessária |
| 3 | Fragmentos de 480 B, CRC-16, remontagem robusta | muitos quadros e corrupção não detectada |
| 4 | Caches da V03 | a mesma conta refeita a cada pacote |
| 5 | Log em blocos e leitura de RAM espaçada | trabalho não criptográfico a cada pacote |
| 6 | V02 e V03 em vários núcleos | só 1 dos 4 núcleos era usado |
| 7 | Opção de verificar a assinatura com o `ring` | V02 lenta em ARM |
| 8 | Roteiro e scripts das medições | medições manuais, sujeitas a erro |

### 6.2 Passos 1 e 2: a remoção da PoE

**Como era.** O campo 5 tinha a witness **e** a PoE, com os números escritos como **texto hexadecimal**. Um número de 256 bytes ocupava 512. No ESP-42, a parte da PoE era a própria witness repetida.

**Como ficou.** O campo 5 é a witness pura, em 256 bytes binários. O controlador confere `w^H(id) = A` diretamente.

**Por que é mais rápido:**

| | `hash_to_prime` | Exponenciações |
|---|---|---|
| Com PoE | 2 | 2 |
| Direta | 1 | 1 |

Nos sensores em que a prova Q vale 1 (ESP-01 e ESP-02), a segunda exponenciação é quase gratuita. O caso completo é o do ESP-42, o sensor usado nas medições.

**Por que não perde segurança:**

- quem impede a falsificação é o acumulador (*Strong RSA*), não a PoE;
- a conta direta **é** a definição de pertencer ao grupo;
- a PoE ainda dependia de hipóteses extras (*adaptive root* e Fiat-Shamir), que deixam de ser necessárias.

**Se perguntarem "com mais sensores a PoE não compensaria?"** Não. O custo depende do tamanho do expoente, e não do tamanho do grupo. Cada pacote prova a pertinência de um só sensor, e o expoente tem sempre 256 bits. A PoE compensaria se uma única prova cobrisse muitos sensores de uma vez, por exemplo num *gateway* que juntasse as leituras de vários. Isso cabe em trabalhos futuros.

**Correção ao TCC:** o texto atribui à PoE a verificação em tempo constante. Quem garante isso é o acumulador.

**Chaves inteiras no CBOR.** As chaves do mapa passaram de texto (`"1"`) para número (`1`). Economiza 5 bytes e deixa o código igual ao que o texto do TCC já mostrava.

### 6.3 Passo 3: o enlace de rádio

- **Fragmentos de 480 B em vez de 200 B.** Cada quadro tem um custo fixo (esperar o rádio, pausa de 50 ms, cabeçalho). Menos quadros, menos custo fixo. O valor 480 deixa folga até o limite de 500 B do módulo.
- **CRC-16 no lugar do campo de tamanho.** Antes, um quadro corrompido podia chegar às verificações e aparecer como "ataque rejeitado". Agora é descartado antes e contado como **perda de enlace**, e as duas estatísticas não se misturam.
- **Remontagem que não aceita contradição.** Se dois fragmentos do mesmo pacote discordam, o pacote inteiro é descartado, porque não dá para saber qual é o verdadeiro. A memória usada também tem limite.

O pacote chegou ao **mínimo possível com esses esquemas**: assinatura (256 B) mais witness (256 B) já passam de 480 B, então nunca caberia em um quadro só.

**Cuidado ao explicar o ganho:** a maior parte da redução do tempo no ar vem do pacote menor (remoção da PoE e do hexadecimal). O fragmento maior ajuda por diminuir o número de quadros.

### 6.4 Passo 4: os caches da V03

São duas memórias no controlador:

1. **H(id)**: o primo de um sensor nunca muda. Calcula-se uma vez.
2. **Witness já verificada**: se o sensor mandar os mesmos 256 bytes já aprovados contra o acumulador atual, a conta daria o mesmo resultado. Basta comparar os bytes.

Daí os termos usados nas tabelas:

| Termo | Significado |
|---|---|
| V03 **a frio** | conta completa (1º pacote de cada sensor) |
| V03 com **H(id) em cache** | só a exponenciação |
| V03 **a quente** | só a comparação de bytes |

**Por que é seguro:**

- a assinatura é conferida **antes**, em todo pacote;
- só entra no cache uma witness que passou na conta completa;
- um único bit diferente força a conta de novo;
- trocar o acumulador **esvazia os caches**, então um sensor revogado não passa por estar na memória. Um teste automático confere isso.

### 6.5 Passo 5: o que não é criptografia

O controlador escrevia cada linha do log imediatamente e lia o uso de RAM a cada pacote. Agora o log é gravado em blocos, por uma thread própria, e a RAM é lida a cada 20 pacotes. Isso **não muda o que o cronômetro da verificação inclui**. O efeito é no intervalo entre pacotes, ou seja, na vazão.

### 6.6 Passo 6: vários núcleos

```text
recepção (1 thread):  C00 → V01 → V01b ──▶ fila ──▶ workers (até 4):  V02 → V03
```

As etapas baratas continuam em sequência, porque a V01b precisa de uma memória única. As caras são distribuídas entre os workers.

**O detalhe delicado** é o que fazer quando a cópia de um pacote chega com o original ainda em verificação:

- rejeitar a cópia na hora permitiria a um atacante mandar uma falsificação primeiro e **barrar o pacote legítimo**;
- verificar as duas ao mesmo tempo poderia **aceitar as duas**.

A solução é a cópia esperar o veredito da primeira. Se a primeira for aceita, a cópia é duplicata. Se for rejeitada, a cópia é verificada.

O paralelismo aumenta **quantos pacotes por segundo** o controlador atende. Ele não acelera a verificação de um pacote isolado.

### 6.7 Passo 7: a biblioteca da assinatura

A V02 pode usar o `rsa` (Rust puro, o do TCC) ou o `ring` (com rotinas em assembly para ARM). **O esquema é o mesmo**: mesma chave, mesma assinatura, mesmo resultado. Muda só a implementação. O `ring` foi o escolhido para as sessões da otimizada e da baseline, depois de medido no Pi (Seção 9.2).

---

## 7. Por que o Docker foi usado

**Em uma frase:** o Docker foi usado para **compilar** os programas num ambiente fixo. O Raspberry Pi não tem Docker, e o controlador medido roda direto no sistema dele.

### 7.1 O problema

O controlador é escrito em Rust e precisa rodar no Pi. Havia três obstáculos:

1. **Processadores diferentes.** O computador é x86-64, e o Pi é ARM de 64 bits (aarch64). Um programa compilado para um não roda no outro. É preciso **compilação cruzada**: compilar num, para rodar no outro.
2. **Há código em C no meio.** As contas com números de 2048 bits usam a biblioteca GMP, escrita em C. Só o compilador de Rust não basta; é preciso também um compilador C que gere código ARM. Além disso, o projeto não compila no Windows nativo.
3. **O ambiente do TCC se perdeu.** Sem saber as versões exatas usadas, não dá para reproduzir o binário. O artigo não podia repetir esse problema.

### 7.2 A solução

Um **contêiner** Docker é como uma caixa que traz um Linux com ferramentas já instaladas, sempre iguais. O projeto usa o `cross`, uma ferramenta do Rust que compila **dentro** de uma dessas caixas, já preparada com o compilador C para ARM.

```text
Computador com Windows
 └─ WSL (Ubuntu 22.04)
     └─ contêiner Docker (imagem do cross: Ubuntu 24.04, gcc para ARM)
          compila ──▶ udp_controller (binário ARM)
                          │  copiado por ssh
                          ▼
                     Raspberry Pi: executa direto, sem Docker
```

A imagem está fixada no `Cross.toml` pelo **digest**, uma impressão digital do conteúdo. Mesmo que os autores publiquem outra versão com o mesmo nome, o projeto continua usando exatamente aquela. Com o Rust fixado em `rust-toolchain.toml` e as dependências em `Cargo.lock`, as três versões são compiladas nas mesmas condições.

### 7.3 Onde entrou e onde não entrou

| Uso | Docker? |
|---|---|
| Compilar os programas do Pi | **sim** |
| Rodar o controlador no Pi | não |
| Preparar os artefatos da central e gerar a carga da vazão, no computador | **sim** |
| Enviar os pacotes da dinamicidade com sensores virtuais, no computador | **sim** (explicado abaixo) |
| Enviar a bateria de ataques, no computador | não (Python no WSL) |
| Compilar e gravar o firmware medido no ESP32 | não (PlatformIO no Windows) |
| Testes e ensaio dos scripts durante o desenvolvimento, sem o hardware | sim, e nada disso é resultado do artigo |

**O caso da dinamicidade.** O programa que envia esses pacotes foi compilado na imagem, com uma versão da biblioteca básica do Linux (glibc 2.39) mais nova que a do Ubuntu 22.04 do WSL. Por isso ele não abriu direto no WSL e foi executado dentro da mesma imagem que o compilou. O Pi não teve esse problema, porque a glibc dele é mais nova (2.41).

**Isso afeta os tempos?** Os tempos de verificação são medidos **dentro do Pi**, pelo próprio controlador, sem Docker. No teste de vazão, o gerador de carga roda em contêiner no computador. Por isso o script vigia se ele manteve a taxa pedida e, se não manteve, informa que o limite foi o gerador, e não o controlador.

### 7.4 Alternativas

- **Compilar no próprio Pi:** possível, mas lento, e ocuparia com ferramentas e calor a máquina que será medida.
- **Instalar o compilador ARM no WSL:** funcionaria, mas as versões dependeriam do que o Ubuntu oferecesse no dia.

### 7.5 Sugestão de texto para o artigo

> "Os binários do controlador foram gerados por compilação cruzada para aarch64 com a ferramenta *cross* 0.2.5 e o Rust 1.97.1, em uma imagem de contêiner fixada por *digest*. As três versões avaliadas usam o mesmo ambiente. A execução no Raspberry Pi é nativa, sem contêiner."

---

## 8. Como as medições foram organizadas

### 8.1 A montagem

- Raspberry Pi 3B+ ligado à rede por cabo.
- ESP32 ligado à USB do notebook, que registra o que ele imprime.
- Um par de rádios E49 em 433 MHz, a cerca de 1,3 m, na mesma posição em todas as sessões.
- Sala com ar-condicionado, porque o Pi reduz o clock quando esquenta.
- Governor `ondemand` (o padrão): o clock varia de 600 a 1.400 MHz conforme a carga. Só a ablação testou também o clock fixo.

### 8.2 Rádio ou UDP?

Os testes usam dois meios de transporte, e **as verificações são as mesmas** nos dois.

| | Rádio | UDP (rede local) |
|---|---|---|
| Quem envia | o ESP32 real | o notebook, na maioria dos casos |
| Usado para | perda, atraso, tempo de verificação em uso real | ataques, B1, dinamicidade, vazão |
| Por quê | é o cenário do projeto | há um só par de rádios, e o canal é lento demais para centenas de ataques ou para saturar o controlador |

### 8.3 Proteções contra erro

Os scripts em `scripts/medicao` recusam ou acusam situações que estragariam uma medição:

- conferem se o binário no Pi é **do commit esperado**;
- conferem governor, relógio e espaço em disco;
- só deixam **uma medição por vez**;
- gravam em cada log a versão, as opções, a temperatura, o clock e o estado de limitação, no início e no fim;
- rodam a sessão desligada do terminal, para uma queda de conexão não interrompê-la.

### 8.4 Preparação, feita uma vez

No PowerShell:

```powershell
wsl -d Ubuntu-22.04 -- bash -lc 'bash /mnt/c/Users/*/Documents/Artigo/accumulatorGSIPP/scripts/medicao/preparar.sh builds'
```

```powershell
powershell -ExecutionPolicy Bypass -File "$env:USERPROFILE\Documents\Artigo\accumulatorGSIPP\scripts\medicao\windows.ps1" preparar
```

```powershell
wsl -d Ubuntu-22.04 -- bash -lc '~/artigo/preparar copiar raspberry@IP_DO_PI'
```

O primeiro compila as três versões para o Pi. O segundo compila os três firmwares. O terceiro copia os pacotes para o Pi e confere tudo.

---

## 9. Os testes, um por um

| # | Teste | Pergunta | Transporte |
|---|---|---|---|
| 9.1 | Teste rápido | está tudo funcionando? | UDP e rádio |
| 9.2 | Backend da V02 | `rsa` ou `ring`? | nenhum |
| 9.3 | Sessões de rádio | como o sistema se comporta em uso real? | rádio |
| 9.4 | Ataques | os ataques são barrados, e pela camada certa? | UDP |
| 9.5 | Pacotes legítimos (B1) | quanto custa verificar um pacote bom? | UDP |
| 9.6 | Ablação da V03 | tirar a PoE acelera sem mudar o veredito? | nenhum |
| 9.7 | Vazão | quantos pacotes por segundo o Pi aguenta? | UDP |
| 9.8 | Operações do acumulador | o custo cresce com o número de sensores? | nenhum |
| 9.9 | Dinamicidade, sensores virtuais | revogar e adicionar funciona em todos os casos? | UDP |
| 9.10 | Dinamicidade, ESP32 físico | funciona com um dispositivo real? | UDP por Wi-Fi |
| 9.11 | Processamento no ESP32 | o acumulador pesa no sensor? | rádio |

### 9.1 Teste rápido

**Por que existe.** Uma sessão longa ocupa 3 horas. Descobrir no fim que a antena estava solta ou que o relógio estava errado custaria o dia.

**Objetivo.** Validar a montagem. **Não gera resultado para o artigo.** As sessões longas só são liberadas depois que ele passa.

**Passo a passo:**

1. Gravar no ESP32 o firmware da versão otimizada e deixar o monitor aberto.
2. Iniciar o teste, que faz, em ordem: conferência do Pi; 100 pacotes legítimos por UDP em cada uma das três versões; duas rodadas curtas do caminho da vazão; benchmark da V02; 5 minutos de rádio.
3. Ler o veredito, item por item.

```powershell
C:\artigo\medir gravar otimizada
```

```powershell
wsl -d Ubuntu-22.04 -- bash -lc '~/artigo/medir rapido'
```

**Critério no rádio:** pelo menos 45 aceitos, nenhum rejeitado e no máximo 3 perdidos.

### 9.2 Escolha do backend da V02

**Por que existe.** Sem a PoE e com os caches, a assinatura passa a ser quase todo o tempo de verificação. Valia saber se outra implementação do mesmo RSA seria melhor no Pi. O ganho no computador não serve de prova, porque o processador é outro.

**Objetivo.** Primeiro, garantir que `rsa` e `ring` dão **o mesmo veredito**. Depois, comparar o tempo.

**Passo a passo:**

1. **Equivalência.** 67 casos gerados na hora, com assinaturas válidas e defeituosas: chave errada, mensagem alterada, bit trocado, tamanho errado, codificações erradas. Uma única divergência encerra o teste com erro.
2. **Tempo em carga contínua**, com 500 repetições. O processador fica no clock alto.
3. **Tempo com 1 s de pausa**, com 30 repetições. O clock cai entre uma e outra, como no uso real pelo rádio.
4. Os dois backends se alternam a cada repetição, para temperatura e clock afetarem os dois por igual.

Faz parte do teste rápido. A escolha fica registrada com:

```powershell
wsl -d Ubuntu-22.04 -- bash -lc '~/artigo/medir backend ring'
```

### 9.3 Sessões de rádio

**Por que existem.** É o teste principal, com o sensor, o rádio e o controlador reais.

**Objetivo.** Medir, em cada versão:

- **PER** (taxa de perda de pacotes), pelos saltos do contador;
- **atraso**, pela diferença entre o timestamp do sensor e o relógio do Pi;
- **tempo de verificação**, total e por etapa;
- **memória** do controlador;
- **tipo de erro no enlace** (CRC, COBS ou remontagem incompleta).

**Por que 3 horas.** Perdas são raras. Em 30 minutos passam poucas centenas de pacotes, e o intervalo de confiança da PER fica largo demais para comparar versões. A baseline estava planejada para 30 minutos e também foi feita em **3 horas**, porque a banca criticou a duração menor do teste sem acumulador.

| Sessão | Duração | Papel |
|---|---|---|
| Otimizada `longa` | 3 h | o sistema completo |
| Otimizada `justa` | 30 min | só o efeito do protocolo |
| Referência | 3 h | o "antes" |
| Baseline | 3 h | sem acumulador |

A `justa` é curta porque seu papel é comparar o **tempo de verificação**, que varia pouco. **Ela não serve para comparar a PER.**

**Passo a passo** (repetido para cada versão):

1. Gravar no ESP32 o firmware daquela versão. Referência e otimizada têm quadros diferentes e não conversam entre si.
2. Conferir no monitor a mensagem `NTP sincronizado!`. Sem o relógio certo, a V01 rejeita tudo.
3. Iniciar a sessão. O script confirma que há pacotes aceitos no primeiro minuto; se não houver, encerra e avisa.
4. Não mexer em nada até o fim. O ESP32 envia um pacote, espera 4 s e repete.
5. A sessão termina sozinha e grava o resumo e as condições finais.

```powershell
C:\artigo\medir gravar referencia
```

```powershell
wsl -d Ubuntu-22.04 -- bash -lc '~/artigo/medir sessao referencia'
```

Para a baseline, a duração em minutos vai no fim:

```powershell
wsl -d Ubuntu-22.04 -- bash -lc '~/artigo/medir sessao baseline 180'
```

**Cuidados:**

- O intervalo real entre pacotes é 4 s **mais** o tempo de assinar e transmitir. Pacotes maiores têm intervalo maior, então o número de pacotes em 3 h difere entre as versões.
- O atraso é medido em segundos inteiros por pacote e depende dos dois relógios. Use a média de muitos pacotes, e não valores isolados.
- **Conferência com o TCC:** o roteiro definiu antes das medições os limites aceitáveis para a referência. Dentro deles, a montagem reproduz o TCC e serve de base de comparação.

### 9.4 Bateria de ataques

**Por que existe.** É a prova experimental de segurança. Não basta o ataque ser rejeitado: é preciso que seja rejeitado **pela camada certa**. Se um pacote com witness falsa caísse na V01, o teste não diria nada sobre o acumulador.

**Objetivo.** Verificar que não há falso positivo (pacote legítimo rejeitado) nem falso negativo (ataque aceito), e que cada ataque para onde o projeto prevê.

**Premissa importante.** Nos cenários S1, S2, S3, S5 e S6, o atacante **tem a chave privada do ESP-42**. É uma hipótese pessimista de propósito: se a assinatura fosse inválida, a V02 barraria tudo e a V03 nunca seria testada.

| Cenário | O que o atacante faz | Deve parar em (otimizada) |
|---|---|---|
| **B1** | nada; é o pacote legítimo de controle | aceito |
| **S1** | witness inventada: 256 bytes aleatórios em formato válido | V03 aritmética |
| **S2** | witness vazia | V03 sintática |
| **S3** | witness verdadeira com 16 bytes invertidos | V03 aritmética |
| **S4** | ID clonado, com witness verdadeira, mas assinado com outra chave | V02 |
| **S5** | witness verdadeira, mas de **outro** sensor (ESP-02) | V03 aritmética |
| **S6** | witness fora da forma única: N − w, acima de N/2, 255 e 257 bytes | V03 sintática |
| **R1** | pacote com timestamp de 30 s atrás | V01 |
| **R2** | reenvio idêntico logo após o original | V01b (o original é aceito) |
| **D1** | 4 pacotes malformados: aleatório, tipos errados, truncado, vazio | C00 |
| **D2** | rajada de 100 pacotes aleatórios de 128 B, sem pausa | C00 |
| **F5** | só na baseline: pacote com o campo 5, da versão completa | C00 |

São 100 pacotes por cenário, menos no D1 (4). No R2, cada réplica tem um original legítimo antes. Totais enviados: **1.004** na referência, **1.104** na otimizada (que tem o S6) e **704** na baseline, que não tem os cenários da witness.

**O que mudou em relação ao TCC:** na referência, como no TCC, S1 e S3 param na V03 **sintática**, porque estragam o formato da prova. Na otimizada, qualquer sequência de 256 bytes até N/2 tem formato válido, e quem barra é a conta. O **S6 é novo**.

**Passo a passo:**

1. Subir no Pi um controlador novo, na versão a testar.
2. O notebook envia os cenários em ordem fixa, com 0,2 s entre pacotes.
3. Encerrar o controlador e copiar o log.
4. Comparar, pacote a pacote, a camada obtida com a esperada.
5. Repetir para a referência, a otimizada, a otimizada `justa` e a baseline.

```powershell
wsl -d Ubuntu-22.04 -- bash -lc '~/artigo/medir lote ataques'
```

**Cuidado: perda na rede não é erro de segurança.** UDP não garante entrega. Em algumas rodadas, poucos pacotes não chegaram, o que desloca a sequência e quebra a comparação por posição. A conferência passou a alinhar as duas sequências, admitindo só pacotes **ausentes** (até 2%) e nunca um veredito trocado. Informe no artigo os números de enviados e de recebidos.

**O teste também mede tempo:** quanto o controlador gasta até o veredito em cada camada. Isso mostra o valor da ordem *fail-fast* e qual é o ataque mais caro para o Pi.

### 9.5 Pacotes legítimos (B1)

**Por que existe.** Dá o custo de um pacote bom sem a influência do rádio, com mais controle, e permite comparar com o mesmo teste do TCC.

**Objetivo.** Comparar o tempo de verificação das quatro configurações nas mesmas condições.

**Passo a passo:**

1. Subir um controlador **novo**, para começar sem nada em cache.
2. Enviar 100 pacotes legítimos.
3. Encerrar e conferir.
4. Fazer isso com referência, otimizada, otimizada `justa` e baseline.
5. Repetir a volta inteira **3 vezes**.

```powershell
wsl -d Ubuntu-22.04 -- bash -lc '~/artigo/medir lote b1'
```

**Por que 3 repetições intercaladas.** O clock do Pi varia. Medindo todas as versões em cada volta, uma mudança de temperatura ou de clock não favorece uma só.

**Por que separar o 1º pacote.** Nele nada está em cache. Misturá-lo com os outros esconderia as duas informações.

### 9.6 Ablação da V03, com e sem PoE

**Por que existe.** Em um estudo de **ablação**, retira-se uma peça e mede-se a diferença. Remover a PoE foi a maior mudança em relação ao TCC, e o argumento teórico precisava de evidência. É o teste que responde ao avaliador que perguntar pela PoE.

**Objetivo.** Mostrar que a verificação direta (a) dá **o mesmo veredito** e (b) é mais rápida, isolando só a conta: sem rádio, sem CBOR, sem assinatura.

| Modo comparado | Conta |
|---|---|
| Com PoE | a do TCC |
| Direta | `hash_to_prime` + exponenciação |
| Direta, com H(id) em cache | só a exponenciação |

**Passo a passo:**

1. **Equivalência, sempre antes de medir.** Os três modos precisam concordar em: 3 pares legítimos, 6 pares trocados (witness de um com ID de outro), 150 witnesses aleatórias e 192 com um bit invertido. Qualquer divergência encerra com erro.
2. **Tempo**, com os três modos se alternando, em três condições:

| Condição | Repetições por sensor | Por quê |
|---|---|---|
| Governor `ondemand`, carga contínua | 200 | condição padrão do Pi |
| Governor `performance`, carga contínua | 200 | clock fixo, sem essa variação |
| `ondemand` com 1 s de pausa | 30 | imita o rádio, em que o clock cai entre pacotes |

3. Restaurar o governor original, mesmo se houver erro.

```powershell
wsl -d Ubuntu-22.04 -- bash -lc '~/artigo/medir lote ablacao'
```

**Cuidado:** o custo varia com o ID, porque a busca pelo primo leva um número diferente de tentativas para cada um. São só 3 IDs, então mostre também os valores por ID.

### 9.7 Vazão

**Por que existe.** O TCC **estimou** a capacidade do controlador dividindo 1 pela latência. Essa estimativa ignora filas, log e o uso de vários núcleos. Aqui a capacidade foi **medida**.

**Objetivo.** Achar a maior taxa que o controlador sustenta, com 1, 2 e 4 workers e com e sem caches.

**Quando se considera que ele "acompanhou":** nenhum pacote descartado pelo sistema operacional **e** o último veredito no máximo 0,25 s atrasado.

**Passo a passo:**

1. Gerar 100 **sensores virtuais**, cada um com chave e witness próprias. Só os dados públicos vão para o Pi.
2. **Achar o limite:** começar em 50 pacotes/s e dobrar, em rodadas de 10 s, até ele não acompanhar.
3. **Confirmar:** testar por 30 s frações dessa capacidade (95%, 90%, 85%, 80%, 70%, 60%). A primeira que ele sustentar é a vazão máxima. Se já passar em 95%, a taxa sobe de 15 em 15% até falhar.
4. Repetir até 3 vezes uma rodada que falhe por pouco, para uma oscilação de rede não virar limite do controlador.
5. Fazer isso em **7 configurações** da otimizada e em 3 da baseline.

```powershell
wsl -d Ubuntu-22.04 -- bash -lc '~/artigo/medir lote vazao'
```

```powershell
wsl -d Ubuntu-22.04 -- bash -lc '~/artigo/medir lote vazao-baseline'
```

A vazão da otimizada foi medida duas vezes, para ver a variação.

**Cuidados:**

- **A configuração "como no TCC" não é a referência.** É o binário otimizado com 1 worker, sem cache, com log completo e a biblioteca `rsa`, já sem PoE. A versão de referência não teve a vazão medida.
- As outras seis configurações usam o `ring`. Entre "como no TCC" e "1 worker, sem cache" mudam, portanto, **o log e a biblioteca da V02**.
- É um teste por UDP. **No rádio, o gargalo é o canal**, muito mais lento que o controlador. A vazão mostra que o controlador não é o limite, e não quantos sensores cabem em um canal de rádio.
- Este teste aquece o Pi. Temperatura e clock foram registrados na segunda rodada.

### 9.8 Operações do acumulador

**Por que existe.** Sustenta duas afirmações: que o controlador não sofre quando a rede cresce, e que o custo de atualizar o grupo fica com a central.

**Objetivo.** Medir cada operação com N = 10, 50, 100, 500 e 1.000 sensores: criar o grupo, adicionar, revogar, atualizar uma witness, atualizar todas e verificar.

**Passo a passo:**

1. Criar um grupo com N sensores fictícios.
2. Repetir as operações individuais 20 vezes, as pesadas (sobre o grupo inteiro) 5 vezes e a verificação 200 vezes.
3. Passar ao próximo N.

```powershell
wsl -d Ubuntu-22.04 -- bash -lc '~/artigo/medir lote bench'
```

**Cuidados:**

- Mede a **biblioteca original**, que não foi alterada, então a verificação deste teste **ainda inclui a PoE**. O efeito de removê-la está na ablação.
- Foi rodado no Pi para poder ser comparado com a Tabela 8 do TCC. No sistema real, essas operações, menos a verificação, são da central, que é um computador mais rápido.

### 9.9 Dinamicidade, com sensores virtuais

**Por que existe.** Revogar é a razão de haver um acumulador. É preciso mostrar que **quem sai é barrado**, que **quem fica continua funcionando** e que **quem entra passa a ser aceito**.

**Os três estados do grupo:**

```text
A1 = {ESP-01, ESP-02, ESP-42}   grupo inicial
A2 = {ESP-01, ESP-02}           ESP-42 revogado
A3 = {ESP-01, ESP-02, ESP-99}   ESP-99 adicionado
```

| Cenário | Acumulador | Situação | Esperado |
|---|---|---|---|
| F1-A | A1 | ESP-42 autorizado | aceito |
| F1-B | A1 | ESP-02 autorizado | aceito |
| F3-A | A2 | ESP-42 **revogado**, com assinatura ainda válida | rejeitado, V03 |
| F3-B | A2 | ESP-02 com witness **antiga** | rejeitado, V03 |
| F3-C | A2 | ESP-02 com witness **atualizada** | aceito |
| F4-A | A3 | ESP-99, sensor **novo** | aceito |
| F4-B | A3 | ESP-02 com witness atualizada | aceito |
| F4-C | A3 | ESP-02 com witness antiga | rejeitado, V03 |
| F4-D | A3 | ESP-42 continua fora | rejeitado, V03 |

A fase 2 não aparece porque é a revogação em si, feita pela central, sem envio de pacotes.

**O ponto central do F3-A:** a chave pública do ESP-42 **continua cadastrada** no Pi, e a assinatura continua válida. Só o acumulador mudou. Logo, a rejeição se deve a ele.

**Passo a passo:**

1. A central gera A1, A2 e A3 e as witnesses, com as operações dinâmicas da biblioteca.
2. Subir o controlador com A1 e enviar 50 pacotes por cenário.
3. Repetir com A2 e com A3.
4. Conferir cada veredito no log do Pi.

```powershell
wsl -d Ubuntu-22.04 -- bash -lc '~/artigo/medir lote dinamicidade'
```

No ambiente atual, esse comando esbarra na versão da glibc (Seção 7.3). Na medição final, o programa que envia os pacotes foi executado dentro da imagem Docker.

### 9.10 Dinamicidade, com o ESP32 físico

**Por que existe.** Repete, com um dispositivo de verdade, a parte do teste do TCC em que o ESP32 participa, agora com a witness sem PoE.

**Objetivo.** Mostrar que o sensor é revogado **sem que nada mude nele**.

**Passo a passo:**

1. Gravar o firmware UDP, com a identidade do ESP-42.
2. **Fase A1**, 3 minutos: os pacotes devem ser aceitos.
3. **Fase A2**, 3 minutos: o ESP32 continua ligado, com o mesmo firmware. Só o acumulador do Pi muda. Os pacotes devem ser rejeitados na V03 aritmética.
4. Gerar a identidade do ESP-99 e regravar **a mesma placa** com ela.
5. **Fase A3**, 3 minutos: os pacotes devem ser aceitos.
6. Voltar à identidade padrão.

```powershell
wsl -d Ubuntu-22.04 -- bash -lc '~/artigo/medir fase A1'
```

```powershell
wsl -d Ubuntu-22.04 -- bash -lc '~/artigo/medir identidade ESP-99'
```

**Cuidados:**

- Há uma só placa. Ela fez o papel dos dois sensores, um de cada vez. Diga isso no artigo.
- Foi por Wi-Fi, como no TCC. O roteador perdia pacotes demais naquele local, então as três fases usaram uma rede temporária criada pelo próprio Pi. Isso afeta a entrega dos pacotes, não a verificação.
- "Trocar o acumulador" significou **reiniciar o controlador** com outro arquivo. Não há troca com ele em funcionamento.

### 9.11 Processamento no ESP32

**Por que existe.** O sensor é o dispositivo mais limitado. É preciso saber se o acumulador pesa nele.

**Objetivo.** Comparar, nas três versões, o tempo para assinar e montar o pacote. A transmissão não entra.

**Passo a passo.** Não há sessão própria: o ESP32 imprime esse tempo a cada pacote, e o notebook grava durante as sessões de rádio.

### 9.12 O que não foi medido

**Energia.** O medidor INA219 não estava mais disponível. O valor do TCC vale **só para a versão do TCC**. Dá para dizer que a otimizada transmite menos quadros e menos bytes, mas não que ela economiza uma quantidade de energia.

---

## 10. Das medições às tabelas

Os logs do Pi, do WSL e do Windows são juntados, e as tabelas saem dos logs por script, sem digitação:

```powershell
wsl -d Ubuntu-22.04 -- bash -lc '~/artigo/medir finalizar'
```

As tabelas ficam em `C:\artigo\resultados\tabelas`, em CSV e LaTeX. Os gráficos saem das tabelas, com `python scripts/medicao/gerar_graficos.py`.

**Estatística usada, para descrever na metodologia:**

| Método | Para quê | Em palavras simples |
|---|---|---|
| Clopper-Pearson, 95% | PER | faixa em que a perda real provavelmente está; vale mesmo com zero perdas |
| Teste exato de Fisher | PER entre versões | a diferença de perdas poderia ser acaso? |
| Mann-Whitney | tempos entre versões | uma versão tende a ser mais rápida? Não supõe curva normal |
| Rayleigh | perdas periódicas | as perdas se concentram em um mesmo ponto do ciclo de 5 min? |

**Limite dos testes:** Fisher e Mann-Whitney supõem pacotes independentes. Na referência, as perdas se repetem em ciclos de cerca de 5 minutos, o que viola essa hipótese. Informe os valores de p com essa ressalva.

**Média ou mediana?** A mediana resiste a pausas ocasionais do sistema. Onde houver poucos valores muito altos, use a mediana e conte que eles existiram.

---

## 11. Cuidados ao escrever

### 11.1 Pontos que um avaliador pode atacar

**1. A witness viaja sem sigilo.** Este é o ponto mais importante. Quem escuta o rádio lê a witness do sensor. Portanto:

- só com a witness copiada, o atacante **não** passa, porque falta a chave privada (S4);
- com a chave privada vazada **e** a witness copiada do ar, o atacante **passa**, até o sensor ser revogado.

Os cenários S1, S2, S3, S5 e S6 mostram que uma chave vazada não basta **sem a witness certa**. Eles não mostram que o acumulador detecta uma chave roubada. A contribuição defensável do acumulador é a **revogação**: descoberto o vazamento, troca-se um valor e o sensor deixa de ser aceito, mesmo com chave, assinatura e witness antiga corretas. Evite frases como "protege contra credenciais comprometidas" sem esse complemento. O TCC tem uma parecida na conclusão.

**2. "Não bastaria apagar a chave pública do sensor revogado?"** Neste protótipo, com um controlador, isso também o barraria. A resposta é de arquitetura: com o acumulador, a lista de autorizados vira um valor de tamanho fixo, definido só pela central, igual para todos os controladores, sem lista de revogação a distribuir e consultar. Reconheça o outro lado: o controlador **ainda guarda uma chave pública por sensor**, e só o estado de *autorização* é constante.

**3. Toda mudança no grupo exige atualizar os outros sensores.** Hoje, por USB. É a principal limitação prática. A atualização de uma witness não usa segredo, então fazê-la pelo rádio é um trabalho futuro natural.

**4. O cache muda o significado do "custo da V03".** Com ele, a conta criptográfica acontece uma vez por sensor e por acumulador, e não a cada pacote. Informe sempre os dois valores, a frio e a quente, e diga que um ataque com witness falsa não se beneficia do cache.

**5. Alcance dos resultados.** Um sensor real, um par de rádios, cerca de 1,3 m, em ambiente interno. Não há medição em via, com vários sensores disputando o canal, nem de longa distância.

### 11.2 Ressalvas técnicas das comparações

- Na referência, três linhas de log por pacote aceito são escritas **dentro** do trecho cronometrado; na otimizada, nenhuma. O efeito deve ser pequeno, mas não foi medido e favorece a otimizada.
- Ao comparar a `longa` com a referência, diga que mudaram juntos o protocolo, a biblioteca da V02, os caches e o paralelismo.
- Não atribua a queda da PER só ao número de quadros. Pacote menor, menos quadros e enquadramento novo mudaram juntos.
- A causa do ciclo de perdas de 5 minutos não foi identificada. Escreva isso, sem arriscar uma explicação.

### 11.3 O que pode ser dito e o que evitar

| Pode dizer | Evite |
|---|---|
| "a verificação não depende do número de sensores, por causa do acumulador RSA" | "graças à PoE" |
| "a implementação da V02 mudou, o esquema não" | "trocamos o algoritmo de assinatura" |
| "a revogação troca um único valor no controlador" | "a revogação não tem custo" |
| "o controlador sustenta X pacotes/s por UDP" | "o sistema suporta X sensores no rádio" |
| "menos bytes e menos quadros transmitidos" | "consome menos energia" |
| "nenhum ataque da bateria foi aceito" | "o sistema é imune a ataques" |

---

## 12. O que aproveitar do TCC e o que mudar

| Parte do TCC | Situação |
|---|---|
| Introdução, problema, trabalhos relacionados | aproveitar; conferir se os números citados não são os antigos |
| Fundamentação: IoT, ITS, RSA, acumuladores | aproveitar |
| Fundamentação: PoE | reescrever. Pode virar a justificativa de **não** usá-la |
| Modelo de ameaça | aproveitar, com o esclarecimento da Seção 11.1, item 1 |
| Arquitetura (TMC, sensor, controlador) | aproveitar |
| Fases do protocolo e figuras com "witness e PoE" | atualizar o campo 5, a V03 e as figuras |
| Mapa CBOR | atualizar o campo 5 (256 B, binário) |
| Fragmentação | reescrever: 480 B, 2 quadros, CRC-16 |
| Metodologia: hardware e métricas | aproveitar; retirar a energia ou citá-la como do TCC |
| Metodologia: cenários | acrescentar S6, corrigir a camada de S1 e S3, descrever ablação e vazão |
| Resultados | substituir por inteiro |

**Erros do TCC a não repetir:**

- a PER de 5,05% da sessão longa contou como perdidos pacotes enviados depois que o registro do Pi já havia terminado. O valor correto daqueles logs é 2,59%;
- o tempo constante atribuído à PoE.

**Esqueleto possível para o artigo:**

1. Introdução
2. Fundamentação e trabalhos relacionados
3. Protocolo: papéis, modelo de ameaça, pacote e verificações (Seções 2 a 4 daqui)
4. Implementação e otimizações (Seção 6)
5. Metodologia: três versões, montagem, testes e estatística (Seções 5, 8, 9 e 10)
6. Resultados, nesta ordem: segurança e dinamicidade → ablação → rádio → vazão → escalabilidade
7. Discussão e limitações (Seção 11)
8. Conclusão e trabalhos futuros: atualização das witnesses pelo rádio, vários sensores reais, agregação com PoE em *gateway*, energia

A ordem dos resultados responde às dúvidas do leitor em sequência: funciona? A principal mudança se justifica? Como se comporta em uso real? Até onde aguenta?

---

## 13. Glossário

| Termo | Significado |
|---|---|
| **Ablação** | medir o efeito de retirar um componente |
| **Acumulador (A)** | valor único que representa todos os sensores autorizados |
| **Backend** | a biblioteca que executa uma tarefa; aqui, `rsa` ou `ring` na V02 |
| **Baseline** | versão sem acumulador, para comparação |
| **CBOR** | formato binário de dados, parecido com JSON |
| **COBS** | codificação que retira os zeros do quadro, para usar `0x00` como separador |
| **Compilação cruzada** | compilar em um tipo de processador para rodar em outro |
| **Contêiner** | ambiente Linux isolado, com ferramentas em versões fixas |
| **CRC** | código que detecta corrupção acidental |
| **DVFS, governor** | mecanismo que varia o clock do processador, e a regra que o controla |
| **Fail-fast** | parar na primeira verificação que falhar |
| **hash_to_prime, H(id)** | função que transforma o ID em um número primo |
| **NTP** | protocolo que acerta o relógio pela rede |
| **PER** | taxa de perda de pacotes |
| **PoE** | prova de exponenciação, usada no TCC e removida |
| **Strong RSA** | hipótese matemática que torna inviável falsificar a witness |
| **Tag** | marcador fixo de um ponto do histórico do Git |
| **TMC** | central que gerencia os sensores |
| **Vazão** | pacotes por segundo que o controlador sustenta |
| **Witness (w)** | prova individual de que o sensor está no grupo |
| **Worker** | thread que executa a V02 e a V03 |
| **WSL** | Linux dentro do Windows |
