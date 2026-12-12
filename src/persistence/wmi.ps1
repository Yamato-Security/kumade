# WMI permanent event subscriptions in every namespace, read from the running WMI
# service with Windows PowerShell 5.1. Each instance is written as one JSON line
# with all of its properties; errors are reported per namespace and class.
$ErrorActionPreference = 'Stop'
$classes = @('__EventFilter', '__EventConsumer', '__FilterToConsumerBinding', '__TimerInstruction')
function Write-Line($value) { [Console]::WriteLine(($value | ConvertTo-Json -Compress -Depth 6)) }
function Convert-Value($value) {
  if ($null -eq $value) { return $null }
  if ($value -is [byte[]]) {
    try { return (New-Object Security.Principal.SecurityIdentifier($value, 0)).Value } catch { return [BitConverter]::ToString($value) }
  }
  if ($value -is [Array]) { return @($value | ForEach-Object { [string]$_ }) }
  return [string]$value
}
$queue = New-Object System.Collections.Queue
$queue.Enqueue('root')
$namespaces = 0
$objects = 0
$stop = $false
while ($queue.Count -gt 0 -and -not $stop) {
  $namespace = $queue.Dequeue()
  $namespaces++
  if ($namespaces -gt 2000) { Write-Line @{ Kind = 'Error'; Namespace = $namespace; Class = ''; Message = 'Namespace limit of 2000 reached' }; break }
  try {
    foreach ($child in @(Get-WmiObject -Namespace $namespace -Class __NAMESPACE)) { $queue.Enqueue("$namespace\$($child.Name)") }
  } catch {
    Write-Line @{ Kind = 'Error'; Namespace = $namespace; Class = '__NAMESPACE'; Message = $_.Exception.Message }
  }
  foreach ($class in $classes) {
    try {
      foreach ($item in @(Get-WmiObject -Namespace $namespace -Class $class)) {
        $objects++
        if ($objects -gt 10000) { $stop = $true; throw 'Object limit of 10000 reached' }
        $properties = [ordered]@{}
        foreach ($property in $item.Properties) {
          if ($null -ne $property.Value) { $properties[$property.Name] = Convert-Value $property.Value }
        }
        Write-Line @{ Kind = 'Object'; Namespace = $namespace; Class = [string]$item.__CLASS; RelPath = [string]$item.__RELPATH; Properties = $properties }
      }
    } catch {
      $message = $_.Exception.Message
      # A namespace without the subscription system classes is not an error.
      if ($message -notmatch 'Invalid class|0x80041010') {
        Write-Line @{ Kind = 'Error'; Namespace = $namespace; Class = $class; Message = $message }
      }
      if ($stop) { break }
    }
  }
}
Write-Line @{ Kind = 'Complete'; Namespaces = $namespaces; Objects = $objects }
