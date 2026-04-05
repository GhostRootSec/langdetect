#!/usr/bin/env python3
"""
langdetect.py — Detects the programming language of a source file by analyzing
its content, not its extension.

Usage:
    python langdetect.py <file>
    python langdetect.py <file> --verbose
"""

import re
import sys
import argparse
from pathlib import Path


# ---------------------------------------------------------------------------
# Language fingerprints
# Each entry: (language_name, list_of_(pattern, weight) tuples)
# Higher total weight  =>  more confident match.
# ---------------------------------------------------------------------------

LANGUAGES = [
    ("Python", [
        (r"^\s*def\s+\w+\s*\(", 8),
        (r"^\s*class\s+\w+.*:", 7),
        (r"^\s*import\s+\w+", 5),
        (r"^\s*from\s+\w[\w.]*\s+import\s+", 6),
        (r"^\s*if\s+__name__\s*==\s*['\"]__main__['\"]", 10),
        (r"^\s*@\w+(\.\w+)*(\(.*\))?\s*$", 4),       # decorators
        (r":\s*$", 3),                                  # colon-terminated blocks
        (r"^\s*#.*$", 2),                               # hash comments
        (r"^\s*print\s*\(", 4),
        (r"^\s*elif\s+", 5),
        (r"^\s*except(\s+\w+)?:", 5),
        (r"^\s*with\s+.+\s+as\s+", 5),
        (r"^\s*lambda\s+\w*:", 5),
        (r"f['\"].*\{.*\}.*['\"]", 4),                 # f-strings
        (r"^\s*async\s+def\s+", 6),
        (r"^\s*await\s+", 5),
        (r"^\s*yield\s+", 4),
        (r":\s*#.*$", 2),
    ]),

    ("JavaScript", [
        (r"^\s*(var|let|const)\s+\w+\s*=", 8),
        (r"^\s*function\s+\w+\s*\(", 7),
        (r"=>\s*{", 6),                                 # arrow functions
        (r"^\s*console\.(log|error|warn)\s*\(", 6),
        (r"^\s*require\s*\(", 5),
        (r"^\s*import\s+.*\s+from\s+['\"]", 6),
        (r"^\s*export\s+(default\s+)?", 6),
        (r"===|!==", 5),
        (r"^\s*document\.", 5),
        (r"^\s*window\.", 4),
        (r"\.then\s*\(", 4),
        (r"\.catch\s*\(", 4),
        (r"^\s*async\s+function\s+", 6),
        (r"await\s+", 4),
        (r"prototype\.", 5),
        (r"^\s*//.*$", 2),
        (r"/\*[\s\S]*?\*/", 2),
        (r"^\s*new\s+\w+\s*\(", 4),
        (r"typeof\s+\w+", 4),
        (r"===\s*(null|undefined|true|false)", 4),
    ]),

    ("TypeScript", [
        (r":\s*(string|number|boolean|any|void|never|object|unknown)\b", 9),
        (r"^\s*interface\s+\w+\s*{", 9),
        (r"^\s*type\s+\w+\s*=", 8),
        (r"<\w+(\[\])?>", 5),                           # generics
        (r"^\s*(private|public|protected|readonly)\s+", 7),
        (r"^\s*enum\s+\w+\s*{", 8),
        (r"^\s*abstract\s+class\s+", 7),
        (r"\?\.", 4),                                   # optional chaining
        (r"!\.", 4),                                    # non-null assertion
        (r"as\s+\w+", 5),
        (r"^\s*import\s+.*\s+from\s+['\"]", 4),
        (r"^\s*(var|let|const)\s+\w+\s*=", 4),
        (r"===|!==", 4),
    ]),

    ("Java", [
        (r"^\s*public\s+(static\s+)?((void|int|String|boolean|double|float|long|char|byte|short|\w+)\s+)?\w+\s*\(", 9),
        (r"^\s*(public|private|protected)\s+class\s+\w+", 9),
        (r"^\s*import\s+[\w.]+;", 8),
        (r"^\s*package\s+[\w.]+;", 9),
        (r"System\.out\.print(ln)?\s*\(", 7),
        (r"@Override", 6),
        (r"new\s+\w+\s*\(", 5),
        (r"instanceof\s+\w+", 5),
        (r"^\s*(final|static)\s+", 4),
        (r"throws\s+\w+", 5),
        (r"//.*$", 2),
        (r"/\*\*[\s\S]*?\*/", 3),
    ]),

    ("C", [
        (r"^\s*#include\s*[<\"][\w./]+[>\"]", 10),
        (r"^\s*#define\s+\w+", 7),
        (r"^\s*(int|void|char|float|double|long|short|unsigned)\s+\w+\s*\(", 7),
        (r"printf\s*\(", 6),
        (r"scanf\s*\(", 6),
        (r"malloc\s*\(", 6),
        (r"free\s*\(", 5),
        (r"sizeof\s*\(", 5),
        (r"->", 4),
        (r"\*\w+\s*=", 4),                              # pointer dereference assign
        (r"^\s*struct\s+\w+\s*{", 6),
        (r"^\s*typedef\s+", 5),
        (r"//.*$", 2),
        (r"/\*[\s\S]*?\*/", 2),
        (r"^\s*NULL\b", 3),
    ]),

    ("C++", [
        (r"^\s*#include\s*<(iostream|vector|string|map|set|algorithm|memory|thread|mutex|fstream|sstream)\s*>", 10),
        (r"^\s*using\s+namespace\s+\w+;", 9),
        (r"std::", 8),
        (r"cout\s*<<", 8),
        (r"cin\s*>>", 7),
        (r"^\s*class\s+\w+(\s*:\s*(public|private|protected)\s+\w+)?\s*{", 8),
        (r"^\s*template\s*<", 8),
        (r"^\s*(public|private|protected):", 6),
        (r"new\s+\w+\s*\(", 4),
        (r"delete\s+(\[\])?\w+", 5),
        (r"::\w+", 4),
        (r"^\s*#include\s*[<\"][\w./]+[>\"]", 6),
        (r"//.*$", 2),
        (r"/\*[\s\S]*?\*/", 2),
        (r"nullptr\b", 6),
        (r"auto\s+\w+\s*=", 5),
    ]),

    ("C#", [
        (r"^\s*using\s+[\w.]+;", 7),
        (r"^\s*(public|private|protected|internal)\s+(static\s+)?(class|interface|enum|struct)\s+\w+", 9),
        (r"^\s*namespace\s+[\w.]+", 9),
        (r"Console\.Write(Line)?\s*\(", 7),
        (r"^\s*\[.*\]$", 5),                            # attributes
        (r"var\s+\w+\s*=", 5),
        (r"string\s+\w+\s*=", 5),
        (r"=>", 4),
        (r"^\s*(get|set)\s*{", 5),
        (r"async\s+Task", 6),
        (r"await\s+", 4),
        (r"//.*$", 2),
        (r"/\*[\s\S]*?\*/", 2),
        (r"\.NET|\.net", 4),
    ]),

    ("Go", [
        (r"^\s*package\s+\w+", 9),
        (r"^\s*import\s+\(", 8),
        (r"^\s*func\s+\w+\s*\(", 9),
        (r"^\s*func\s+\(\w+\s+\*?\w+\)\s+\w+\s*\(", 9),  # method
        (r":=", 8),
        (r"^\s*var\s+\w+\s+\w+", 6),
        (r"^\s*type\s+\w+\s+(struct|interface)\s*{", 8),
        (r"fmt\.(Print|Println|Printf|Sprintf|Errorf)\s*\(", 7),
        (r"^\s*go\s+\w+\s*\(", 6),                     # goroutine
        (r"^\s*defer\s+", 6),
        (r"^\s*chan\s+", 5),
        (r"err\s*!=\s*nil", 7),
        (r"//.*$", 2),
    ]),

    ("Rust", [
        (r"^\s*fn\s+\w+\s*\(", 9),
        (r"^\s*let\s+(mut\s+)?\w+", 8),
        (r"^\s*use\s+[\w:]+;", 7),
        (r"^\s*(pub\s+)?(struct|enum|trait|impl)\s+\w+", 8),
        (r"println!\s*\(", 7),
        (r"->\s*\w+", 5),
        (r"&(mut\s+)?\w+", 4),
        (r"^\s*match\s+\w+\s*{", 7),
        (r"=>", 4),
        (r"unwrap\(\)|expect\(", 5),
        (r"Option<|Result<", 6),
        (r"Vec<|HashMap<|HashSet<", 5),
        (r"//.*$", 2),
        (r"//!.*$|/\*\*[\s\S]*?\*/", 3),
        (r"#\[derive\(", 6),
        (r"'[a-z]+\b", 4),                              # lifetimes
    ]),

    ("Ruby", [
        (r"^\s*def\s+\w+", 8),
        (r"^\s*class\s+\w+(\s*<\s*\w+)?$", 8),
        (r"^\s*module\s+\w+", 7),
        (r"^\s*require(_relative)?\s+['\"]", 6),
        (r"\bdo\s*(\|.*\|)?\s*$", 6),
        (r"\bend\b", 5),
        (r"puts\s+", 5),
        (r"p\s+['\"]", 4),
        (r"\.each\s+do", 5),
        (r":\w+\s*=>", 5),
        (r"^\s*attr_(reader|writer|accessor)\s+", 6),
        (r"#.*$", 2),
        (r"=begin[\s\S]*?=end", 3),
    ]),

    ("PHP", [
        (r"<\?php", 10),
        (r"\$\w+\s*=", 8),
        (r"^\s*function\s+\w+\s*\(", 6),
        (r"echo\s+", 6),
        (r"^\s*(public|private|protected)\s+function\s+", 7),
        (r"^\s*class\s+\w+(\s+extends\s+\w+)?(\s+implements\s+\w+)?\s*{", 7),
        (r"->", 4),
        (r"::", 3),
        (r"array\s*\(", 5),
        (r"isset\s*\(|empty\s*\(", 5),
        (r"//.*$|#.*$", 2),
        (r"/\*[\s\S]*?\*/", 2),
        (r"^\s*namespace\s+[\w\\]+;", 7),
        (r"^\s*use\s+[\w\\]+;", 5),
    ]),

    ("Swift", [
        (r"^\s*import\s+\w+$", 6),
        (r"^\s*(var|let)\s+\w+\s*:", 7),
        (r"^\s*func\s+\w+\s*\(", 8),
        (r"^\s*(class|struct|enum|protocol|extension)\s+\w+", 8),
        (r"print\s*\(", 4),
        (r"^\s*guard\s+", 6),
        (r"if\s+let\s+|if\s+var\s+", 6),
        (r"^\s*@IBOutlet|@IBAction|@objc", 8),
        (r"nil\b", 4),
        (r"optional|Optional<", 5),
        (r"//.*$", 2),
    ]),

    ("Kotlin", [
        (r"^\s*fun\s+\w+\s*\(", 10),
        (r"^\s*(val|var)\s+\w+\s*:", 8),               # typed val/var — Kotlin style
        (r"^\s*(data\s+)?class\s+\w+", 7),
        (r"^\s*companion\s+object", 10),                # companion object — Kotlin-only
        (r"^\s*suspend\s+fun\s+", 10),                  # suspend fun — Kotlin-only
        (r"println\s*\(", 5),
        (r"^\s*import\s+[\w.]+", 4),
        (r"when\s*\(.*\)\s*{", 8),
        (r"\?\.", 6),
        (r"!!", 5),
        (r":\s*(Int|String|Boolean|Double|Float|Long|List|Map|Set)\b", 8),  # Kotlin type annotations
        (r"lambdaOf|runBlocking|coroutineScope", 8),
        (r"//.*$", 2),
    ]),

    ("Shell/Bash", [
        (r"^#!/(bin|usr/bin)/(bash|sh|zsh|ksh|fish)", 10),
        (r"^\s*#!.*sh\b", 9),
        (r"^\s*echo\s+", 5),
        (r"^\s*if\s+\[+\s*", 6),
        (r"^\s*fi\s*$", 6),
        (r"^\s*done\s*$", 5),
        (r"^\s*for\s+\w+\s+in\s+", 6),
        (r"^\s*while\s+\[+", 5),
        (r"\$\{?\w+\}?", 5),
        (r"^\s*export\s+\w+=", 5),
        (r"^\s*source\s+|^\s*\.\s+\./", 4),
        (r"^\s*#.*$", 2),
        (r"&&|\|\|", 3),
        (r"2>&1", 5),
    ]),

    ("HTML", [
        (r"<!DOCTYPE\s+html", 10),
        (r"<html[\s>]", 9),
        (r"<head[\s>]", 7),
        (r"<body[\s>]", 7),
        (r"<div[\s>]", 5),
        (r"<p[\s>]", 4),
        (r"<script[\s>]", 5),
        (r"<style[\s>]", 5),
        (r"</\w+>", 4),
        (r'class=["\']\w', 4),
        (r'id=["\']\w', 4),
        (r"href=[\"']", 4),
    ]),

    ("CSS", [
        (r"^\s*[\w#.:*\[\]>~+,\s]+\s*{", 7),
        (r"^\s*(color|background|font|margin|padding|border|display|position|width|height|flex|grid)\s*:", 8),
        (r"^\s*@(media|keyframes|import|font-face|supports)\s+", 8),
        (r":\s*(hover|focus|active|nth-child|before|after)", 7),
        (r"var\s*\(--", 6),
        (r"^\s*/\*.*\*/\s*$", 3),
        (r";\s*$", 3),
        (r"px|em|rem|vh|vw|%", 4),
    ]),

    ("SQL", [
        (r"\bSELECT\b.*\bFROM\b", 10),
        (r"\bINSERT\s+INTO\b", 9),
        (r"\bUPDATE\b.*\bSET\b", 9),
        (r"\bDELETE\s+FROM\b", 9),
        (r"\bCREATE\s+(TABLE|DATABASE|INDEX|VIEW|PROCEDURE|FUNCTION)\b", 9),
        (r"\bDROP\s+(TABLE|DATABASE|INDEX|VIEW)\b", 9),
        (r"\bALTER\s+TABLE\b", 8),
        (r"\bWHERE\b.*=", 5),
        (r"\bJOIN\b|\bINNER\s+JOIN\b|\bLEFT\s+JOIN\b", 7),
        (r"\bGROUP\s+BY\b|\bORDER\s+BY\b|\bHAVING\b", 7),
        (r"--.*$", 3),
        (r"/\*[\s\S]*?\*/", 2),
    ]),

    ("Lua", [
        (r"^\s*local\s+\w+\s*=", 8),
        (r"^\s*function\s+\w+[\w.]*\s*\(", 8),
        (r"\bend\b", 5),
        (r"\bthen\b", 5),
        (r"\belseif\b", 6),
        (r"^\s*require\s*\(['\"]", 6),
        (r"print\s*\(", 4),
        (r"--.*$", 5),
        (r"--\[\[[\s\S]*?\]\]", 4),
        (r"#\w+", 3),                                   # length operator
        (r"\bnil\b", 4),
        (r"\bipairs\b|\bpairs\b", 6),
    ]),

    ("R", [
        (r"<-\s*", 9),
        (r"^\s*library\s*\(", 8),
        (r"^\s*require\s*\(", 6),
        (r"^\s*\w+\s*<-\s*function\s*\(", 9),
        (r"^\s*data\.frame\s*\(", 8),
        (r"^\s*ggplot\s*\(", 8),
        (r"^\s*setwd\s*\(|^\s*getwd\s*\(", 6),
        (r"print\s*\(|cat\s*\(", 4),
        (r"c\s*\(", 4),
        (r"#.*$", 2),
        (r"TRUE|FALSE\b", 4),
        (r"\bNA\b|\bNULL\b|\bNaN\b|\bInf\b", 4),
    ]),

    ("Haskell", [
        (r"^\s*module\s+\w+\s+where", 10),
        (r"^\s*import\s+(qualified\s+)?[\w.]+", 7),
        (r"^\s*\w+\s*::\s*[\w\s\->()\[\]{}]+$", 8),    # type signatures
        (r"^\s*data\s+\w+\s*=", 8),
        (r"^\s*type\s+\w+\s*=", 6),
        (r"^\s*newtype\s+\w+\s*=", 7),
        (r"^\s*instance\s+", 7),
        (r"where\s*$", 5),
        (r"\blet\b.*\bin\b", 5),
        (r"\bdo\b\s*$", 4),
        (r"--.*$", 3),
        (r"\{-[\s\S]*?-\}", 3),
        (r"=>\s*", 4),
    ]),

    ("Scala", [
        (r"^\s*object\s+\w+(\s+extends\s+\w+)?\s*{?", 10),        # object declaration
        (r"\bextends\s+App\b", 12),                                 # extends App — Scala-only
        (r"^\s*def\s+\w+\(.*\)\s*:\s*\w+\s*=", 9),                 # def foo(): ReturnType = — ): before = avoids Python typed defaults
        (r"^\s*val\s+\w+\s*=", 7),
        (r"^\s*var\s+\w+\s*=", 6),
        (r"^\s*case\s+class\s+\w+", 10),
        (r"^\s*case\s+object\s+\w+", 9),
        (r"^\s*sealed\s+(abstract\s+)?class\s+", 9),
        (r"^\s*trait\s+\w+", 8),
        (r"scala\.", 9),                                            # scala.io, scala.util, etc.
        (r"for\s*\(\w+\s*<-", 10),                                 # for (x <- ...) — Scala for-comprehension
        (r"(?-i:List\[[A-Z]\w*\]|Map\[[A-Z]\w*,\s*[A-Z]\w*\]|Set\[[A-Z]\w*\]|Array\[[A-Z]\w*\])", 9),  # Scala capitalized generics; case-sensitive to exclude Python's list[int]
        (r"\d+\s+to\s+\d+|\d+\s+until\s+\w+", 9),                 # integer ranges: 1 to 10, 0 until n
        (r"StdIn\.readLine|scala\.io\.StdIn", 12),                 # Scala stdlib — very distinctive
        (r"\w+\.main\s*\(args\)", 10),                             # Object.main(args) — Scala entry point
        (r"^\s*case\s+\w.*=>", 9),                                 # case arm in match
        (r"^\s*\w+\s+match\s*\{", 10),                             # match expression — Scala
        (r"\bimplicit\b", 9),                                      # implicit — Scala-only keyword
        (r"for\s*\{[\s\S]*?yield", 9),                             # for/yield comprehension
        (r"Character\.codePointAt", 7),
        (r"System\.exit\s*\(", 5),
        (r"println\s*\(", 5),
        (r"^\s*import\s+[\w.{}_]+", 4),
        (r"//.*$", 2),
    ]),

    ("Dart", [
        (r"^\s*import\s+['\"]package:[^'\"]+['\"];", 10),
        (r"^\s*void\s+main\s*\(\s*\)\s*{", 9),
        (r"^\s*(class|enum|mixin|extension)\s+\w+", 8),
        (r"^\s*(final|const)\s+\w+\s*=", 7),
        (r"=>\s*", 4),
        (r"\bFuture<\w+>|\bStream<\w+>", 7),
        (r"\basync\b|\bawait\b", 5),
        (r"\brequired\s+this\.\w+", 8),
        (r"\bsetState\s*\(", 8),
        (r"\bWidget\b|\bBuildContext\b|\bStatelessWidget\b|\bStatefulWidget\b", 8),
    ]),

    ("PowerShell", [
        (r"^\s*param\s*\(", 9),
        (r"^\s*\$\w+\s*=", 6),
        (r"^\s*function\s+\w+\s*{", 8),
        (r"\bWrite-Host\b|\bWrite-Output\b|\bWrite-Error\b", 8),
        (r"\bGet-\w+|\bSet-\w+|\bNew-\w+|\bInvoke-\w+", 9),
        (r"\b\$PSVersionTable\b|\b\$PSScriptRoot\b", 10),
        (r"\|\s*(Where-Object|Select-Object|ForEach-Object)\b", 8),
        (r"-eq|-ne|-gt|-lt|-like|-match", 6),
        (r"^\s*#.*$", 2),
    ]),

    ("Objective-C", [
        (r"^\s*#import\s+[<\"][\w./+]+[>\"]", 10),
        (r"@interface\s+\w+", 10),
        (r"@implementation\s+\w+", 10),
        (r"@end\b", 8),
        (r"^\s*[-+]\s*\([^)]*\)\s*\w+", 9),
        (r"\[[A-Za-z_][\w: ]+\]", 9),
        (r"@property\s*\(", 8),
        (r"@autoreleasepool\b", 8),
        (r"\bNSLog\s*\(", 8),
        (r"nil\b", 4),
    ]),

    ("Julia", [
        (r"^\s*function\s+\w+\s*\(", 9),
        (r"^\s*mutable\s+struct\s+\w+|^\s*struct\s+\w+", 9),
        (r"^\s*using\s+\w+(?:\.\w+)*", 7),
        (r"^\s*import\s+\w+(?:\.\w+)*", 6),
        (r"\bend\b", 5),
        (r"println\s*\(", 4),
        (r"\b::\s*[A-Z]\w*", 7),
        (r"\bwhere\s*\{", 7),
        (r"\bDict\{.*\}|\bArray\{.*\}", 7),
        (r"\bnothing\b|\bmissing\b", 6),
    ]),

    ("Clojure", [
        (r"^\s*\(ns\s+[\w.-]+", 10),
        (r"^\s*\(defn\s+\w+", 10),
        (r"^\s*\(def\s+\w+", 8),
        (r"\(let\s*\[", 7),
        (r"\(->>|\(->", 8),
        (r"\(doseq\s*\[|\(for\s*\[", 7),
        (r"\(println\s+", 5),
        (r":\w+[\w-]*", 4),
        (r"\[\s*\w+[\w-]*\s*\]", 3),
        (r";.*$", 2),
    ]),

    ("Elixir", [
        (r"^\s*defmodule\s+[A-Z]\w*(?:\.[A-Z]\w*)*\s+do", 10),
        (r"^\s*defp?\s+\w+[!?]?\s*(\(.*\))?\s+do", 9),
        (r"^\s*use\s+[A-Z]\w*(?:\.[A-Z]\w*)*", 7),
        (r"^\s*alias\s+[A-Z]\w*(?:\.[A-Z]\w*)*", 7),
        (r"^\s*import\s+[A-Z]\w*(?:\.[A-Z]\w*)*", 6),
        (r"\|>\s*\w+", 9),
        (r"\{:ok,\s*\w+\}|\{:error,\s*\w+\}", 8),
        (r"@\w+\s+", 5),
        (r"\bend\b", 4),
        (r"IO\.puts\s*\(", 8),
    ]),

    ("MATLAB/Octave", [
        (r"^\s*function\s+\[?.*\]?\s*=\s*\w+\s*\(", 10),
        (r"^\s*function\s+\w+\s*\(", 8),
        (r"^\s*end\s*$", 4),
        (r"^\s*%.*$", 4),
        (r"\bclc\b|\bclear\b|\bclose all\b", 8),
        (r"\bzeros\s*\(|\bones\s*\(|\bsize\s*\(|\blength\s*\(", 6),
        (r"\bplot\s*\(|\bsubplot\s*\(|\bfigure\s*\(", 7),
        (r"\b[A-Za-z]\w*\s*=\s*\[.*\];", 5),
    ]),

    ("Solidity", [
        (r"^\s*pragma\s+solidity\s+", 10),
        (r"^\s*contract\s+\w+", 10),
        (r"^\s*(interface|library)\s+\w+", 8),
        (r"\bmsg\.(sender|value|data)\b", 9),
        (r"\bblock\.(timestamp|number)\b", 8),
        (r"\baddress\b\s+\w+", 7),
        (r"\buint\d*\b|\bint\d*\b|\bbytes\d*\b", 6),
        (r"\bpayable\b|\bview\b|\bpure\b|\bevent\b|\bmodifier\b", 8),
        (r"\brequire\s*\(|\bemit\s+\w+\s*\(", 8),
    ]),

    ("Zig", [
        (r"^\s*const\s+std\s*=\s*@import\(\"std\"\);", 10),
        (r"^\s*pub\s+fn\s+main\s*\(\)\s*!?void\s*{", 10),
        (r"^\s*(pub\s+)?fn\s+\w+\s*\(", 8),
        (r"\berror\{.*\}", 7),
        (r"\btry\s+\w+|\bcatch\s*\|\w+\|", 8),
        (r"\bdefer\b|\berrdefer\b", 7),
        (r"@\w+\s*\(", 9),
        (r"\bu8\b|\bi32\b|\busize\b|\bcomptime\b", 6),
    ]),

    ("F#", [
        (r"^\s*module\s+[A-Z]\w*(\.[A-Z]\w*)*", 9),
        (r"^\s*open\s+[A-Z]\w*(\.[A-Z]\w*)*", 8),
        (r"^\s*let\s+(mutable\s+)?\w+\s*=", 9),
        (r"^\s*let\s+rec\s+\w+", 9),
        (r"\|>\s*", 8),
        (r"^\s*match\s+.*\s+with", 9),
        (r"^\s*type\s+\w+\s*=", 7),
        (r"^\s*member\s+this\.\w+", 8),
        (r"printfn\s+\"", 8),
    ]),

    ("OCaml", [
        (r"^\s*let\s+(rec\s+)?\w+\s*=", 9),
        (r"^\s*match\s+.*\s+with", 9),
        (r"^\s*type\s+\w+\s*=", 8),
        (r"\bfun\s+\w+\s*->", 8),
        (r"\bList\.map\b|\bList\.fold_left\b", 8),
        (r"\bArray\.make\b|\bHashtbl\.", 7),
        (r";;\s*$", 6),
        (r"\bPrintf\.printf\b", 7),
    ]),

    ("Nim", [
        (r"^\s*import\s+[a-z]\w*(\s*,\s*[a-z]\w*)*", 8),
        (r"^\s*proc\s+\w+\s*\(", 10),
        (r"^\s*(var|let|const)\s+\w+\s*[:=]", 8),
        (r"\becho\s+", 7),
        (r"\bdiscard\b", 7),
        (r"\bseq\[|\bTable\[", 7),
        (r"\bwhen\s+isMainModule\s*:", 10),
        (r"\biterator\s+\w+", 7),
    ]),

    ("Groovy", [
        (r"^\s*def\s+\w+\s*(\(|=)", 9),
        (r"^\s*class\s+\w+", 7),
        (r"\bprintln\s+", 6),
        (r"\bclosure\b|\{\s*->", 6),
        (r"\b@Grab\b", 10),
        (r"\bimport\s+groovy\.", 9),
        (r"\b\w+\s*\.each\s*\{", 7),
        (r"\?\.\w+", 5),
    ]),

    ("Erlang", [
        (r"^-module\([a-z][a-z0-9_]*\)\.", 10),
        (r"^-export\(\[.*\]\)\.", 10),
        (r"^\s*[a-z][a-z0-9_]*\(.*\)\s*->", 8),
        (r"\bok\s*=\s*", 5),
        (r"\{ok,\s*\w+\}|\{error,\s*\w+\}", 7),
        (r"receive\s+[\s\S]*?end", 9),
        (r"spawn\s*\(", 7),
        (r"io:format\s*\(", 8),
    ]),

    ("Prolog", [
        (r"^\s*:-\s+[a-z][\w_]*(\(.*\))?\.", 10),
        (r"^\s*[a-z][\w_]*\(.*\)\s*:-\s*.*\.", 10),
        (r"\bconsult\s*\(", 7),
        (r"\basserta?\s*\(", 7),
        (r"\bretract\s*\(", 7),
        (r"\bwrite\s*\(", 5),
        (r"(?-i:\b[A-Z][A-Za-z0-9_]*\b)", 1),
    ]),

    ("Fortran", [
        (r"^\s*program\s+\w+", 10),
        (r"^\s*implicit\s+none", 10),
        (r"^\s*(subroutine|function)\s+\w+", 9),
        (r"^\s*end\s+(program|subroutine|function|module)", 8),
        (r"^\s*module\s+\w+", 8),
        (r"^\s*use\s+\w+", 7),
        (r"::\s*\w+", 5),
        (r"\breal\b|\binteger\b|\bcharacter\b|\blogical\b", 6),
        (r"\bwrite\s*\(|\bprint\s*\*", 7),
    ]),

    ("COBOL", [
        (r"\bIDENTIFICATION\s+DIVISION\b", 10),
        (r"\bENVIRONMENT\s+DIVISION\b", 9),
        (r"\bDATA\s+DIVISION\b", 9),
        (r"\bPROCEDURE\s+DIVISION\b", 10),
        (r"\bWORKING-STORAGE\s+SECTION\b", 9),
        (r"\bMOVE\s+.+\s+TO\s+.+", 8),
        (r"\bPERFORM\s+\w+", 8),
        (r"\bDISPLAY\s+\"", 8),
    ]),

    ("Assembly", [
        (r"^\s*section\s+\.(text|data|bss)", 10),
        (r"^\s*global\s+\w+", 8),
        (r"^\s*extern\s+\w+", 7),
        (r"^\s*[a-zA-Z_][\w.]*:\s*$", 6),
        (r"\b(mov|lea|push|pop|cmp|jmp|call|ret|xor|add|sub)\b", 7),
        (r"\b(eax|ebx|ecx|edx|rax|rbx|rcx|rdx|rsp|rbp)\b", 8),
        (r"\bdb\b|\bdw\b|\bdd\b|\bdq\b", 7),
    ]),

    ("Ada", [
        (r"^\s*with\s+[A-Z]\w*(\.[A-Z]\w*)*;", 9),
        (r"^\s*use\s+[A-Z]\w*(\.[A-Z]\w*)*;", 8),
        (r"^\s*procedure\s+[A-Z]\w*\s+is", 10),
        (r"^\s*function\s+[A-Z]\w*\s*\(.*\)\s+return\s+", 9),
        (r"\bbegin\b[\s\S]*\bend\s+[A-Z]\w*;", 8),
        (r"\bPut_Line\s*\(", 8),
        (r"\btype\s+\w+\s+is\s+record", 8),
        (r"\bpragma\s+", 7),
    ]),

    ("D", [
        (r"^\s*module\s+[a-z][\w.]*;", 9),
        (r"^\s*import\s+[a-z][\w.]*;", 8),
        (r"^\s*(class|struct|interface|enum)\s+\w+", 8),
        (r"\bwriteln\s*\(", 8),
        (r"\bmixin\s+", 8),
        (r"\bimmutable\b|\bshared\b|\binout\b", 7),
        (r"\b@safe\b|\b@nogc\b|\bpure\b", 7),
        (r"\bversion\s*\(", 7),
    ]),

    ("Tcl", [
        (r"^\s*proc\s+\w+\s+\{.*\}\s+\{", 10),
        (r"\bputs\s+\"", 7),
        (r"\bset\s+\w+\s+", 7),
        (r"\$\w+", 5),
        (r"\[expr\s+", 8),
        (r"\bif\s*\{.*\}\s*\{", 7),
        (r"\bforeach\s+\w+\s+\$\w+\s*\{", 8),
        (r"\bnamespace\s+eval\s+", 9),
    ]),

    ("VB.NET", [
        (r"^\s*Imports\s+[A-Za-z][\w.]*", 9),
        (r"^\s*(Public|Private|Protected|Friend)?\s*(Class|Module|Structure|Interface)\s+\w+", 9),
        (r"^\s*(Sub|Function)\s+\w+\s*\(", 9),
        (r"^\s*End\s+(Sub|Function|Class|Module|If|Select)", 8),
        (r"\bDim\s+\w+\s+As\s+\w+", 8),
        (r"\bConsole\.Write(Line)?\s*\(", 7),
        (r"\bHandles\s+\w+\.\w+", 8),
        (r"\bByVal\b|\bByRef\b|\bAs\s+\w+", 6),
    ]),

    ("Crystal", [
        (r"^\s*require\s+\"[\w/.-]+\"", 9),
        (r"^\s*(class|module|struct|enum)\s+[A-Z]\w+", 8),
        (r"^\s*def\s+\w+[!?=]?\s*\(.*\)\s*:\s*[A-Z]\w*", 10),
        (r"^\s*def\s+self\.\w+", 8),
        (r"^\s*(property|getter|setter)\s+\w+", 9),
        (r"\bputs\s+\"", 5),
        (r"\b\w+\s*=\s*\w+\.new\b", 6),
        (r"^\s*@[\w\(\):,\s]+", 7),
        (r"\bNil\b|\bInt32\b|\bFloat64\b|\bString\b", 7),
    ]),

    ("V", [
        (r"^\s*module\s+\w+", 10),
        (r"^\s*fn\s+main\s*\(\)\s*{", 10),
        (r"^\s*(pub\s+)?fn\s+\w+\s*\(", 8),
        (r"\bmut\s+\w+\s*:=", 9),
        (r"\b[a-z]\w*\s*:=\s*", 6),
        (r"\bprintln\s*\(", 6),
        (r"^\s*struct\s+[A-Z]\w+\s*{", 8),
        (r"\bmap\[[^\]]+\][^\s]+", 7),
        (r"\bor\s*\{\s*[^}]*\}", 7),
    ]),

    ("Racket", [
        (r"^\s*#lang\s+racket", 10),
        (r"\(define\s+\([\w-]+", 9),
        (r"\(define\s+[\w-]+", 7),
        (r"\(require\s+[\w/.-]+\)", 7),
        (r"\(provide\s+[\w\s-]+\)", 8),
        (r"\(lambda\s*\(", 7),
        (r"\(cond\s*\[", 7),
        (r"\(displayln\s+", 8),
    ]),

    ("Smalltalk", [
        (r"\bTranscript\s+show:\s*'", 10),
        (r"\bself\s+\w+:\s*", 8),
        (r"\b\w+\s+ifTrue:\s*\[", 9),
        (r"\b\w+\s+ifFalse:\s*\[", 8),
        (r"\b\w+\s+do:\s*\[", 7),
        (r"\b\w+\s*:=\s*", 6),
        (r"\^\s*\w+", 7),
        (r"\bsubclass:\s*#\w+", 9),
    ]),

    ("AWK", [
        (r"^\s*BEGIN\s*{", 10),
        (r"^\s*END\s*{", 10),
        (r"\$[0-9]+", 8),
        (r"\bNR\b|\bNF\b|\bFS\b|\bOFS\b", 8),
        (r"\bprint\s+\$[0-9]+", 8),
        (r"\bgsub\s*\(|\bsub\s*\(|\bmatch\s*\(", 7),
        (r"/[^^/\n]+/\s*\{", 7),
        (r"\bawk\s+'", 7),
    ]),

    ("Elm", [
        (r"^\s*module\s+[A-Z][\w.]*\s+exposing\s*\(", 10),
        (r"^\s*import\s+Html(\.\w+)?", 8),
        (r"^\s*type\s+alias\s+[A-Z]\w+\s*=", 9),
        (r"^\s*type\s+[A-Z]\w+\s*=", 8),
        (r"^\s*update\s*:\s*\w+\s*->\s*\w+\s*->\s*\w+", 8),
        (r"^\s*view\s*:\s*\w+\s*->\s*Html\s+\w+", 9),
        (r"\bCmd\s+\w+|\bSub\s+\w+", 7),
        (r"\bBrowser\.(sandbox|element|document|application)", 9),
    ]),

    ("Haxe", [
        (r"^\s*package\s*[a-z0-9_.]*\s*;", 9),
        (r"^\s*import\s+[a-zA-Z_][\w.]*\s*;", 8),
        (r"^\s*(class|interface|enum|typedef|abstract)\s+\w+", 9),
        (r"^\s*public\s+static\s+function\s+main\s*\(\)", 10),
        (r"\btrace\s*\(", 8),
        (r"\bvar\s+\w+\s*:\s*[A-Z]\w+", 7),
        (r"\bNull<\w+>|\bArray<\w+>|\bMap<\w+,\s*\w+>", 7),
        (r"\b@:\w+", 8),
    ]),

    ("Pascal", [
        (r"^\s*program\s+\w+\s*;", 10),
        (r"^\s*unit\s+\w+\s*;", 9),
        (r"^\s*uses\s+[\w,\s]+;", 8),
        (r"^\s*(procedure|function)\s+\w+\s*(\(.*\))?\s*;", 8),
        (r"\bbegin\b", 5),
        (r"\bend\.\b|\bend;\b", 8),
        (r"\bwrite\(\)|\bwriteln\s*\(", 8),
        (r"\bvar\s+[a-z]\w*\s*:\s*\w+\s*;", 7),
    ]),

    ("Perl", [
        (r"^#!/usr/bin/perl|^#!/usr/bin/env\s+perl", 10),
        (r"^\s*use\s+strict;|^\s*use\s+warnings;", 9),
        (r"^\s*my\s+\$\w+\s*=", 8),
        (r"\$\w+", 5),
        (r"@\w+|\%\w+", 5),
        (r"^\s*sub\s+\w+\s*{", 7),
        (r"print\s+['\"]", 5),
        (r"=~\s*/", 6),                                 # regex match
        (r"^\s*use\s+\w[\w:]+;", 5),
        (r"#.*$", 2),
    ]),
]


# ---------------------------------------------------------------------------
# Scoring engine
# ---------------------------------------------------------------------------

def score_content(content: str) -> dict[str, float]:
    """Return a dict mapping language name -> total score."""
    scores: dict[str, float] = {}
    lines = content.splitlines()

    for lang, patterns in LANGUAGES:
        total = 0.0
        for pat, weight in patterns:
            compiled = re.compile(pat, re.MULTILINE | re.IGNORECASE)
            matches = compiled.findall(content)
            if matches:
                # Diminishing returns: cap contribution per pattern
                contribution = weight * min(len(matches), 5)
                total += contribution
        scores[lang] = total

    return scores


def detect_language(content: str, verbose: bool = False):
    scores = score_content(content)
    # Sort by score descending
    ranked = sorted(scores.items(), key=lambda x: x[1], reverse=True)

    best_lang, best_score = ranked[0]
    second_lang, second_score = ranked[1] if len(ranked) > 1 else ("", 0)

    if verbose:
        print("\nAll candidates:")
        for lang, score in ranked:
            if score > 0:
                bar = "#" * int(score / max(best_score, 1) * 30)
                print(f"  {lang:<18} {score:6.1f}  {bar}")
        print()

    if best_score == 0:
        return "Unknown", 0.0, []

    # Confidence: how dominant the winner is relative to the runner-up.
    # Formula: 1 - 0.5*(second/best)
    #   runner-up at  0% → 100%  (sole match)
    #   runner-up at 27% →  86%  (clear winner)
    #   runner-up at 50% →  75%  (moderate lead)
    #   runner-up at100% →  50%  (tied — uncertain)
    if second_score > 0:
        confidence = 1.0 - 0.5 * (second_score / best_score)
    else:
        confidence = 1.0

    # Top 3 non-zero candidates
    top3 = [(lang, score) for lang, score in ranked[:3] if score > 0]

    return best_lang, confidence, top3


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(
        description="Detect the programming language of a source file by content analysis."
    )
    parser.add_argument("file", help="Path to the source file to analyze.")
    parser.add_argument(
        "-v", "--verbose",
        action="store_true",
        help="Show scores for top candidate languages."
    )
    args = parser.parse_args()

    path = Path(args.file)
    if not path.exists():
        print(f"Error: File not found: {path}", file=sys.stderr)
        sys.exit(1)
    if not path.is_file():
        print(f"Error: Not a regular file: {path}", file=sys.stderr)
        sys.exit(1)

    try:
        content = path.read_text(errors="replace")
    except OSError as e:
        print(f"Error reading file: {e}", file=sys.stderr)
        sys.exit(1)

    if not content.strip():
        print("File is empty — cannot determine language.")
        sys.exit(0)

    language, confidence, top3 = detect_language(content, verbose=args.verbose)

    if language == "Unknown":
        print("Language: Unknown (no recognizable patterns found)")
    else:
        print(f"Best match    : {language} ({confidence * 100:.1f}%)")
        if len(top3) > 1:
            others = "  |  ".join(
                f"{lang} ({score / top3[0][1] * 100:.0f}% rel.)"
                for lang, score in top3[1:]
            )
            print(f"Also possible : {others}")


if __name__ == "__main__":
    main()
