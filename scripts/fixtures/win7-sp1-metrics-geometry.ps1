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
 [DllImport("user32.dll", CharSet=CharSet.Unicode)] static extern bool EnumDisplaySettingsW(string device,int mode,IntPtr settings);
 [DllImport("user32.dll", CharSet=CharSet.Unicode)] static extern int ChangeDisplaySettingsExW(string device,IntPtr settings,IntPtr hwnd,uint flags,IntPtr parameter);
 [DllImport("user32.dll")] static extern bool SystemParametersInfoW(uint action,uint param,ref RECT area,uint flags);
 [StructLayout(LayoutKind.Sequential)] struct RECT {public int left,top,right,bottom;}
 public static object Geometry() {
  var captures=new List<object>();
  IntPtr original=Marshal.AllocHGlobal(220),mode=Marshal.AllocHGlobal(220);
  for(int i=0;i<220;i++){Marshal.WriteByte(original,i,0);Marshal.WriteByte(mode,i,0);}
  Marshal.WriteInt16(original,68,220);Marshal.WriteInt16(mode,68,220);
  if(!EnumDisplaySettingsW(null,-1,original)||!EnumDisplaySettingsW(null,-1,mode)) throw new Exception("EnumDisplaySettings");
  RECT saved=new RECT();if(!SystemParametersInfoW(0x30,0,ref saved,0)) throw new Exception("GETWORKAREA");
  try {
   captures.Add(Run());
   Marshal.WriteInt32(mode,172,1024);Marshal.WriteInt32(mode,176,768);Marshal.WriteInt32(mode,72,0x180000);
   int status=ChangeDisplaySettingsExW(null,mode,IntPtr.Zero,4,IntPtr.Zero);
   if(status!=0) throw new Exception("ChangeDisplaySettings "+status);
   System.Threading.Thread.Sleep(2000);captures.Add(Run());
   Marshal.WriteInt32(mode,172,800);Marshal.WriteInt32(mode,176,600);
   if(ChangeDisplaySettingsExW(null,mode,IntPtr.Zero,4,IntPtr.Zero)!=0) throw new Exception("restore intermediate");
   System.Threading.Thread.Sleep(2000);captures.Add(Run());
   Marshal.WriteInt32(mode,172,1024);Marshal.WriteInt32(mode,176,768);
   if(ChangeDisplaySettingsExW(null,mode,IntPtr.Zero,4,IntPtr.Zero)!=0) throw new Exception("second resize");
   System.Threading.Thread.Sleep(2000);captures.Add(Run());
   RECT reserved=new RECT();reserved.left=20;reserved.top=30;reserved.right=1000;reserved.bottom=700;
   if(!SystemParametersInfoW(0x2f,0,ref reserved,0)) throw new Exception("SETWORKAREA");
   System.Threading.Thread.Sleep(500);captures.Add(Run());
  } finally {
   ChangeDisplaySettingsExW(null,original,IntPtr.Zero,4,IntPtr.Zero);
   SystemParametersInfoW(0x2f,0,ref saved,0);Marshal.FreeHGlobal(mode);Marshal.FreeHGlobal(original);
  }
  return captures;
 }
 public static object Run() {
  var metrics=new Dictionary<string,int>();
  string[] names={"SM_CXSCREEN","SM_CYSCREEN","SM_CXVSCROLL","SM_CYHSCROLL","SM_CYCAPTION","SM_CXBORDER","SM_CYBORDER","SM_CXDLGFRAME","SM_CYDLGFRAME","SM_CYVTHUMB","SM_CXHTHUMB","SM_CXICON","SM_CYICON","SM_CXCURSOR","SM_CYCURSOR","SM_CYMENU","SM_CXFULLSCREEN","SM_CYFULLSCREEN","SM_CYKANJIWINDOW","SM_MOUSEPRESENT","SM_CYVSCROLL","SM_CXHSCROLL","SM_DEBUG","SM_SWAPBUTTON"};
  for(int i=0;i<names.Length;i++) metrics.Add(names[i],GetSystemMetrics(i));
  string[] extraNames={"SM_CXMIN","SM_CYMIN","SM_CXSIZE","SM_CYSIZE","SM_CXFRAME","SM_CYFRAME","SM_CXMINTRACK","SM_CYMINTRACK","SM_CXDOUBLECLK","SM_CYDOUBLECLK","SM_CXICONSPACING","SM_CYICONSPACING","SM_CXSMICON","SM_CYSMICON","SM_CYSMCAPTION","SM_CXSMSIZE","SM_CYSMSIZE","SM_CXMENUSIZE","SM_CYMENUSIZE","SM_CXMAXTRACK","SM_CYMAXTRACK","SM_CXMAXIMIZED","SM_CYMAXIMIZED","SM_CXDRAG","SM_CYDRAG","SM_CXFOCUSBORDER","SM_CYFOCUSBORDER","SM_CXPADDEDBORDER"};
  int[] extraIds={28,29,30,31,32,33,34,35,36,37,38,39,49,50,51,52,53,54,55,59,60,61,62,68,69,83,84,92};
  for(int i=0;i<extraNames.Length;i++) metrics.Add(extraNames[i],GetSystemMetrics(extraIds[i]));
  for(int i=76;i<=81;i++) metrics.Add("SM_"+i.ToString(),GetSystemMetrics(i));
  RECT actual=new RECT();if(!SystemParametersInfoW(0x30,0,ref actual,0)) throw new Exception("workarea");
  var colors=new Dictionary<string,uint>();for(int i=0;i<=30;i++) colors.Add(i.ToString(),GetSysColor(i));
  IntPtr dc=GetDC(IntPtr.Zero);int dpiX=GetDeviceCaps(dc,88),dpiY=GetDeviceCaps(dc,90);ReleaseDC(IntPtr.Zero,dc);
  bool composition;int hr=DwmIsCompositionEnabled(out composition);
  return new {os=Environment.OSVersion.VersionString,dpi=new int[]{dpiX,dpiY},dwm_hresult=hr,dwm_composition=composition,
   work_area=new int[]{actual.left,actual.top,actual.right-actual.left,actual.bottom-actual.top},metrics=metrics,syscolors_colorref=colors};
 }
}
'@
Add-Type -AssemblyName System.Web.Extensions
$json=New-Object System.Web.Script.Serialization.JavaScriptSerializer
[IO.File]::WriteAllText('A:\geometry.json',$json.Serialize([DesktopMetricsProbe]::Geometry()))
[IO.File]::WriteAllText('A:\GEOMETRY.OK','complete')
} catch { $_ | Out-File A:\geometry-error.txt; throw }
