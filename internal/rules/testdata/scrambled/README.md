# Scrambled test scripts

Each file is `require("child_process").execSync("echo hello");`, or a few lines
that fetch a text from files.example.org, put through a tool: javascript-obfuscator
5 and 1.12.1, js-confuser 2, the packer of Dean Edwards, and terser. The tests only
read them. Never run them.
