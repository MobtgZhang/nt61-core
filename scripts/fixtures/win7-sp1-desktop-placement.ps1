# Run only in the original, isolated Windows 7 SP1 reference guest.
$ErrorActionPreference = 'Stop'
try {
Add-Type -Language CSharpVersion3 -ReferencedAssemblies System.Windows.Forms,System.Drawing -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Threading;
using System.Windows.Forms;
public class PlacementProbe {
 [StructLayout(LayoutKind.Sequential)] public struct RECT { public int left,top,right,bottom; }
 [StructLayout(LayoutKind.Sequential)] public struct POINT { public int x,y; }
 [StructLayout(LayoutKind.Sequential)] public struct WP {
  public int length,flags,showCmd; public POINT min,max; public RECT normal;
 }
 [DllImport("user32.dll")] static extern bool GetWindowRect(IntPtr w,out RECT r);
 [DllImport("user32.dll")] static extern bool GetWindowPlacement(IntPtr w,ref WP p);
 [DllImport("user32.dll")] static extern bool MoveWindow(IntPtr w,int x,int y,int width,int height,bool repaint);
 [DllImport("user32.dll")] static extern bool SetForegroundWindow(IntPtr w);
 [DllImport("user32.dll")] static extern IntPtr GetForegroundWindow();
 [DllImport("user32.dll")] static extern bool ShowWindow(IntPtr w,int command);
 [DllImport("user32.dll")] static extern bool SetCursorPos(int x,int y);
 [DllImport("user32.dll")] static extern void mouse_event(int flags,int dx,int dy,int data,UIntPtr extra);
 [DllImport("user32.dll")] static extern void keybd_event(byte key,byte scan,int flags,UIntPtr extra);
 static int[] Rect(RECT r) { return new int[]{r.left,r.top,r.right-r.left,r.bottom-r.top}; }
 static object Capture(IntPtr w,string name) {
  RECT r; WP p=new WP(); p.length=Marshal.SizeOf(p);
  if(!GetWindowRect(w,out r)||!GetWindowPlacement(w,ref p)) throw new Exception("window query failed");
  return new {name=name,bounds=Rect(r),normal=Rect(p.normal),show=p.showCmd,foreground=GetForegroundWindow()==w};
 }
 static void Key(byte key) {
  keybd_event(0x5b,0,0,UIntPtr.Zero); keybd_event(key,0,0,UIntPtr.Zero);
  Thread.Sleep(80); keybd_event(key,0,2,UIntPtr.Zero); keybd_event(0x5b,0,2,UIntPtr.Zero);
  Thread.Sleep(900);
 }
 static void Drag(int x,int y,int endX,int endY) {
  SetCursorPos(x,y);Thread.Sleep(150);mouse_event(2,0,0,0,UIntPtr.Zero);Thread.Sleep(150);
  for(int i=1;i<=10;i++){SetCursorPos(x+(endX-x)*i/10,y+(endY-y)*i/10);Thread.Sleep(80);}
  mouse_event(4,0,0,0,UIntPtr.Zero);Thread.Sleep(900);
 }
 public static object Run() {
  var p=Process.Start("notepad.exe"); p.WaitForInputIdle(); Thread.Sleep(700);
  IntPtr w=p.MainWindowHandle; var cases=new List<object>();
  ShowWindow(w,9); MoveWindow(w,100,100,400,300,true); SetForegroundWindow(w); Thread.Sleep(700);
  cases.Add(Capture(w,"normal"));
  foreach(var step in new[]{new {n="left",k=(byte)0x25},new {n="right-after-left",k=(byte)0x27},
   new {n="down-after-right",k=(byte)0x28},new {n="up",k=(byte)0x26},new {n="down-after-maximize",k=(byte)0x28},
   new {n="down-after-normal",k=(byte)0x28}}) {Key(step.k);cases.Add(Capture(w,step.n));}
  ShowWindow(w,9); MoveWindow(w,100,100,400,300,true); SetForegroundWindow(w); Thread.Sleep(300);
  for(int i=0;i<3;i++){Key(0x25);cases.Add(Capture(w,"left-repeat-"+i));}
  ShowWindow(w,9); MoveWindow(w,100,100,400,300,true); SetForegroundWindow(w); Thread.Sleep(300);
  Key(0x25);Key(0x26);cases.Add(Capture(w,"maximize-after-snap"));
  Key(0x28);cases.Add(Capture(w,"down-after-snapped-maximize"));
  Key(0x28);cases.Add(Capture(w,"down-again-after-snapped-maximize"));
  foreach(var sequence in new[]{new byte[]{0x27,0x27,0x27},new byte[]{0x25,0x28},
   new byte[]{0x26,0x25,0x28},new byte[]{0x26,0x28,0x28},new byte[]{0x27,0x25}}) {
   ShowWindow(w,9); MoveWindow(w,100,100,400,300,true); SetForegroundWindow(w); Thread.Sleep(300);
   string name="sequence";
   foreach(byte key in sequence) {name+="-"+key.ToString("X2");Key(key);cases.Add(Capture(w,name));}
  }
  ShowWindow(w,9); MoveWindow(w,100,100,400,300,true); SetForegroundWindow(w); Thread.Sleep(300);
  Drag(200,114,0,200);cases.Add(Capture(w,"drag-left"));
  Drag(200,14,300,200);cases.Add(Capture(w,"drag-out-left"));
  ShowWindow(w,9); MoveWindow(w,100,100,400,300,true); SetForegroundWindow(w); Thread.Sleep(300);
  Drag(200,114,300,0);cases.Add(Capture(w,"drag-top"));
  Drag(200,14,300,200);cases.Add(Capture(w,"drag-out-maximized"));
  foreach(int startX in new int[]{70,200,600,730}) {
   ShowWindow(w,9); MoveWindow(w,100,100,400,300,true); SetForegroundWindow(w); Thread.Sleep(300);
   Key(0x26);Drag(startX,14,300,200);cases.Add(Capture(w,"drag-max-anchor-"+startX));
  }
  p.Kill();
  return new {os=Environment.OSVersion.VersionString,screen=new int[]{Screen.PrimaryScreen.Bounds.Width,Screen.PrimaryScreen.Bounds.Height},
   work_area=new int[]{Screen.PrimaryScreen.WorkingArea.X,Screen.PrimaryScreen.WorkingArea.Y,Screen.PrimaryScreen.WorkingArea.Width,Screen.PrimaryScreen.WorkingArea.Height},cases=cases};
 }
}
'@
Add-Type -AssemblyName System.Web.Extensions
$json = New-Object System.Web.Script.Serialization.JavaScriptSerializer
$result = $json.Serialize([PlacementProbe]::Run())
[IO.File]::WriteAllText('A:\placement.json', $result)
[IO.File]::WriteAllText('A:\COMPLETE.txt', 'Windows 7 SP1 user32 window placement capture complete')
} catch { $_ | Out-File A:\error.txt; throw }
