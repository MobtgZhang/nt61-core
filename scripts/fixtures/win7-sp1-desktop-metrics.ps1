# Read-only measurements, run in the original isolated SP1 reference guest.
$ErrorActionPreference = 'Stop'
try {
Add-Type -Language CSharpVersion3 -ReferencedAssemblies System.Windows.Forms,System.Drawing -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Windows.Forms;
public class DesktopMetricsProbe {
 [DllImport("user32.dll")] static extern int GetSystemMetrics(int index);
 [DllImport("user32.dll")] static extern uint GetSysColor(int index);
 [DllImport("user32.dll")] static extern IntPtr GetDC(IntPtr window);
 [DllImport("user32.dll")] static extern int ReleaseDC(IntPtr window,IntPtr dc);
 [DllImport("gdi32.dll")] static extern int GetDeviceCaps(IntPtr dc,int index);
 [DllImport("dwmapi.dll")] static extern int DwmIsCompositionEnabled(out bool enabled);
 public static object Run() {
  var metrics=new Dictionary<string,int>();
  string[] names={"SM_CXSCREEN","SM_CYSCREEN","SM_CXVSCROLL","SM_CYHSCROLL","SM_CYCAPTION","SM_CXBORDER","SM_CYBORDER","SM_CXDLGFRAME","SM_CYDLGFRAME","SM_CYVTHUMB","SM_CXHTHUMB","SM_CXICON","SM_CYICON","SM_CXCURSOR","SM_CYCURSOR","SM_CYMENU","SM_CXFULLSCREEN","SM_CYFULLSCREEN","SM_CYKANJIWINDOW","SM_MOUSEPRESENT","SM_CYVSCROLL","SM_CXHSCROLL","SM_DEBUG","SM_SWAPBUTTON"};
  for(int i=0;i<names.Length;i++) metrics.Add(names[i],GetSystemMetrics(i));
  string[] extraNames={"SM_CXMIN","SM_CYMIN","SM_CXSIZE","SM_CYSIZE","SM_CXFRAME","SM_CYFRAME","SM_CXMINTRACK","SM_CYMINTRACK","SM_CXDOUBLECLK","SM_CYDOUBLECLK","SM_CXICONSPACING","SM_CYICONSPACING","SM_CXSMICON","SM_CYSMICON","SM_CYSMCAPTION","SM_CXSMSIZE","SM_CYSMSIZE","SM_CXMENUSIZE","SM_CYMENUSIZE","SM_CXMAXTRACK","SM_CYMAXTRACK","SM_CXMAXIMIZED","SM_CYMAXIMIZED","SM_CXDRAG","SM_CYDRAG","SM_CXFOCUSBORDER","SM_CYFOCUSBORDER","SM_CXPADDEDBORDER"};
  int[] extraIds={28,29,30,31,32,33,34,35,36,37,38,39,49,50,51,52,53,54,55,59,60,61,62,68,69,83,84,92};
  for(int i=0;i<extraNames.Length;i++) metrics.Add(extraNames[i],GetSystemMetrics(extraIds[i]));
  var colors=new Dictionary<string,uint>();for(int i=0;i<=30;i++) colors.Add(i.ToString(),GetSysColor(i));
  IntPtr dc=GetDC(IntPtr.Zero);int dpiX=GetDeviceCaps(dc,88),dpiY=GetDeviceCaps(dc,90);ReleaseDC(IntPtr.Zero,dc);
  bool composition;int hr=DwmIsCompositionEnabled(out composition);
  return new {os=Environment.OSVersion.VersionString,dpi=new int[]{dpiX,dpiY},dwm_hresult=hr,dwm_composition=composition,
   work_area=new int[]{Screen.PrimaryScreen.WorkingArea.X,Screen.PrimaryScreen.WorkingArea.Y,Screen.PrimaryScreen.WorkingArea.Width,Screen.PrimaryScreen.WorkingArea.Height},metrics=metrics,syscolors_colorref=colors};
 }
}
'@
Add-Type -AssemblyName System.Web.Extensions
$json=New-Object System.Web.Script.Serialization.JavaScriptSerializer
[IO.File]::WriteAllText('A:\metrics.json',$json.Serialize([DesktopMetricsProbe]::Run()))
[IO.File]::WriteAllText('A:\METRICS.OK','complete')
} catch { $_ | Out-File A:\metrics-error.txt; throw }
