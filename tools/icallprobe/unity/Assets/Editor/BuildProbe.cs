using System;
using System.IO;
using System.Linq;
using System.Text;
using UnityEditor;
using UnityEditor.Build;
using UnityEditor.Build.Reporting;
using UnityEditor.SceneManagement;
using UnityEngine;

// Batch mode entry point. Unity.exe -batchmode -projectPath <project> -executeMethod BuildProbe.Build
public static class BuildProbe
{
    public static void Build()
    {
        // The host creates engine objects by type name, so no engine type may be stripped
        var link = new StringBuilder("<linker>\n");
        var modules = AppDomain.CurrentDomain.GetAssemblies().Select(a => a.GetName().Name)
            .Where(n => n.StartsWith("UnityEngine.") && n.EndsWith("Module")).Distinct().OrderBy(n => n);
        foreach (var module in modules)
            link.Append("  <assembly fullname=\"" + module + "\" preserve=\"all\"/>\n");
        File.WriteAllText("Assets/link.xml", link.Append("</linker>\n").ToString());
        AssetDatabase.Refresh();

        var scene = EditorSceneManager.NewScene(NewSceneSetup.DefaultGameObjects, NewSceneMode.Single);
        new GameObject("ProbeHost").AddComponent<ProbeHost>();
        Directory.CreateDirectory("Assets/Scenes");
        EditorSceneManager.SaveScene(scene, "Assets/Scenes/Main.unity");

        var target = NamedBuildTarget.Standalone;
        PlayerSettings.SetScriptingBackend(target, ScriptingImplementation.IL2CPP);
        PlayerSettings.SetIl2CppCompilerConfiguration(target, Il2CppCompilerConfiguration.Release);
        PlayerSettings.SetManagedStrippingLevel(target, ManagedStrippingLevel.Minimal);
        PlayerSettings.companyName = "IcallProbe";
        PlayerSettings.productName = "IcallProbe";
        PlayerSettings.fullScreenMode = FullScreenMode.Windowed;
        PlayerSettings.defaultScreenWidth = 640;
        PlayerSettings.defaultScreenHeight = 360;
        PlayerSettings.runInBackground = true;

        var report = BuildPipeline.BuildPlayer(new BuildPlayerOptions
        {
            scenes = new[] { "Assets/Scenes/Main.unity" },
            locationPathName = "Builds/IcallProbe.exe",
            target = BuildTarget.StandaloneWindows64,
            options = BuildOptions.None,
        });

        Debug.Log("BuildProbe: " + report.summary.result);
        EditorApplication.Exit(report.summary.result == BuildResult.Succeeded ? 0 : 1);
    }
}
