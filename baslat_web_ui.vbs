Option Explicit

Dim fso, shell, scriptDir, pythonExe, cmd, candidates, idx, candidate

Set fso = CreateObject("Scripting.FileSystemObject")
Set shell = CreateObject("WScript.Shell")

scriptDir = fso.GetParentFolderName(WScript.ScriptFullName)
shell.CurrentDirectory = scriptDir

candidates = Array( _
    scriptDir & "\.venv\Scripts\pythonw.exe", _
    scriptDir & "\.venv\Scripts\python.exe", _
    shell.ExpandEnvironmentStrings("%LOCALAPPDATA%") & "\Programs\Python\Python313\pythonw.exe", _
    shell.ExpandEnvironmentStrings("%LOCALAPPDATA%") & "\Programs\Python\Python312\pythonw.exe", _
    shell.ExpandEnvironmentStrings("%LOCALAPPDATA%") & "\Programs\Python\Python311\pythonw.exe" _
)

pythonExe = ""
For idx = 0 To UBound(candidates)
    candidate = candidates(idx)
    If fso.FileExists(candidate) Then
        pythonExe = candidate
        Exit For
    End If
Next

If pythonExe = "" Then
    ' PATH uzerinde pythonw.exe varsa kullan
    On Error Resume Next
    If shell.Run("where pythonw.exe", 0, True) = 0 Then
        pythonExe = "pythonw.exe"
    End If
    On Error GoTo 0
End If

If pythonExe = "" Then
    MsgBox "Python calistirilabilir dosyasi (.venv\Scripts\pythonw.exe veya Python 3.11/3.12) bulunamadi." & vbCrLf & _
           "Lutfen proje klasorunde sanal ortami (.venv) kurup 'pip install -r requirements.txt' calistirin.", _
           vbCritical, "AI Destekli Depolama Asistani"
    WScript.Quit 1
End If

cmd = """" & pythonExe & """ """ & scriptDir & "\web_ui.py"""
' windowStyle = 0 -> Siyah terminal penceresi gostermeden tamamen gizli baslatir
shell.Run cmd, 0, False
