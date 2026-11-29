export function generateCompletion(shell) {
  const s = String(shell || '').toLowerCase();
  const cmds = 'scan redact guard exec proxy completion';
  const flags = '--json --sarif --share --sanitize --fail-on --no-color --quiet --mcp --version --help';
  if (s === 'bash') {
    return '_ops_cage_completions() {\n  local cur="${COMP_WORDS[COMP_CWORD]}"\n  if [ "${COMP_CWORD}" -eq 1 ]; then\n    COMPREPLY=( $(compgen -W "' + cmds + ' ' + flags + '" -- "$cur") )\n  else\n    COMPREPLY=( $(compgen -W "' + flags + '" -f -- "$cur") )\n  fi\n}\ncomplete -F _ops_cage_completions ops-cage\n';
  }
  if (s === 'zsh') {
    return "#compdef ops-cage\n_ops_cage() {\n  local -a subcmds\n  subcmds=('scan:Audit MCP config or directory' 'redact:Scrub secrets' 'guard:Check shell command' 'exec:Run guarded command' 'proxy:Stdio MCP firewall' 'completion:Print shell completion')\n  _describe 'command' subcmds\n}\ncompdef _ops_cage ops-cage\n";
  }
  if (s === 'fish') {
    return [
      'complete -c ops-cage -f',
      'complete -c ops-cage -n "__fish_use_subcommand" -a "scan" -d "Audit mcp.json or directory"',
      'complete -c ops-cage -n "__fish_use_subcommand" -a "redact" -d "Scrub secrets"',
      'complete -c ops-cage -n "__fish_use_subcommand" -a "guard" -d "Evaluate shell safety"',
      'complete -c ops-cage -n "__fish_use_subcommand" -a "exec" -d "Run guarded command"',
      'complete -c ops-cage -n "__fish_use_subcommand" -a "proxy" -d "Wrap child MCP server"',
      'complete -c ops-cage -n "__fish_use_subcommand" -a "completion" -d "Generate shell completion"',
    ].join('\n') + '\n';
  }
  if (s === 'pwsh' || s === 'powershell') {
    return 'Register-ArgumentCompleter -Native -CommandName ops-cage -ScriptBlock {\n  param($wordToComplete, $commandAst, $cursorPosition)\n  @(\'scan\',\'redact\',\'guard\',\'exec\',\'proxy\',\'completion\',\'--sarif\',\'--json\',\'--share\',\'--fail-on\',\'--no-color\',\'--mcp\',\'--help\') | Where-Object { $_ -like "$wordToComplete*" } | ForEach-Object { [System.Management.Automation.CompletionResult]::new($_, $_, \'ParameterValue\', $_) }\n}\n';
  }
  throw new Error('Unsupported shell "' + shell + '". Choose bash, zsh, fish, or pwsh.');
}
