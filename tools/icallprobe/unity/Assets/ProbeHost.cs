using System;
using System.Collections.Generic;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Text;
using Unity.Collections.LowLevel.Unsafe;
using UnityEngine;

// Creates the engine objects the probe's script asks for and hands their addresses to the probe
public class ProbeHost : MonoBehaviour
{
    [DllImport("version")]
    private static extern int icallprobe_step(byte[] className, int capacity);

    [DllImport("version")]
    private static extern void icallprobe_object(IntPtr native, IntPtr managed);

    // Nothing the script touched may be collected while later calls still hold its address
    private static readonly List<object> Alive = new List<object>();
    private static readonly Dictionary<string, Type> Types = new Dictionary<string, Type>();
    private static readonly FieldInfo CachedPtr = typeof(UnityEngine.Object).GetField("m_CachedPtr", BindingFlags.NonPublic | BindingFlags.Instance);

    private void Start()
    {
        var buffer = new byte[1024];
        while (true)
        {
            var length = icallprobe_step(buffer, buffer.Length);
            if (length <= 0)
                break;
            var name = Encoding.ASCII.GetString(buffer, 0, length);
            object made = null;
            try
            {
                made = Create(name);
            }
            catch (Exception e)
            {
                Debug.Log("ProbeHost: " + name + " failed with " + e.GetType().Name + " " + e.Message);
            }

            Report(made);
        }

        Debug.Log("ProbeHost: script finished");
        Application.Quit();
    }

    private static void Report(object made)
    {
        if (made == null || (made is UnityEngine.Object unityObject && unityObject == null))
        {
            icallprobe_object(IntPtr.Zero, IntPtr.Zero);
            return;
        }

        Alive.Add(made);
        var native = IntPtr.Zero;
        if (made is UnityEngine.Object)
        {
            native = (IntPtr)CachedPtr.GetValue(made);
        }
        else
        {
            var pointer = made.GetType().GetField("m_Ptr", BindingFlags.NonPublic | BindingFlags.Public | BindingFlags.Instance);
            if (pointer != null && pointer.FieldType == typeof(IntPtr))
                native = (IntPtr)pointer.GetValue(made);
        }

        icallprobe_object(native, UnsafeUtility.As<object, IntPtr>(ref made));
    }

    private static Type Find(string name)
    {
        if (Types.TryGetValue(name, out var known))
            return known;
        Type found = null;
        var reflected = name.Replace('/', '+');
        foreach (var assembly in AppDomain.CurrentDomain.GetAssemblies())
        {
            found = assembly.GetType(reflected);
            if (found != null)
                break;
        }

        Types[name] = found;
        return found;
    }

    private static Shader AnyShader()
    {
        var shader = Shader.Find("Sprites/Default");
        return shader != null ? shader : Shader.Find("Legacy Shaders/Diffuse");
    }

    private static object Create(string name)
    {
        switch (name)
        {
            case "UnityEngine.GameObject":
                return new GameObject("probe");
            case "UnityEngine.Transform":
                return new GameObject("probe").transform;
            case "UnityEngine.RectTransform":
                return new GameObject("probe", typeof(RectTransform)).transform;
            case "UnityEngine.Shader":
                return AnyShader();
            case "UnityEngine.Material":
                return new Material(AnyShader());
            case "UnityEngine.Mesh":
                return new Mesh();
            case "UnityEngine.Texture2D":
                return new Texture2D(8, 8);
            case "UnityEngine.Texture3D":
                return new Texture3D(4, 4, 4, TextureFormat.RGBA32, false);
            case "UnityEngine.Texture2DArray":
                return new Texture2DArray(4, 4, 2, TextureFormat.RGBA32, false);
            case "UnityEngine.Cubemap":
                return new Cubemap(4, TextureFormat.RGBA32, false);
            case "UnityEngine.CubemapArray":
                return new CubemapArray(4, 2, TextureFormat.RGBA32, false);
            case "UnityEngine.RenderTexture":
                return new RenderTexture(16, 16, 0);
            case "UnityEngine.CustomRenderTexture":
                return new CustomRenderTexture(16, 16);
            case "UnityEngine.Sprite":
                return Sprite.Create(new Texture2D(8, 8), new Rect(0, 0, 8, 8), new Vector2(0.5f, 0.5f));
            case "UnityEngine.AudioClip":
                return AudioClip.Create("probe", 64, 1, 44100, false);
        }

        var type = Find(name);
        if (type == null)
            return null;
        if (typeof(Component).IsAssignableFrom(type))
            return new GameObject("probe").AddComponent(type);
        if (typeof(ScriptableObject).IsAssignableFrom(type))
            return ScriptableObject.CreateInstance(type);
        return Activator.CreateInstance(type, true);
    }
}
