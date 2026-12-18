using Dapr.Client;
using ILSpyDecompilerService;
using ILSpyDecompilerService.Services;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.AspNetCore.Mvc;
using System;

var builder = WebApplication.CreateBuilder(args);

// Add services to the container
builder.Services.AddControllers().AddDapr();

builder.Services.AddControllers().AddNewtonsoftJson();

// Add our custom services
builder.Services.AddSingleton<S3StorageService>();
// Each project's objects are encrypted with its own key, which web-api hands out through Dapr
builder.Services.AddSingleton<IObjectKeySource>(_ => DaprObjectKeySource.FromEnvironment());
builder.Services.AddSingleton<DecompilerEngine>();
builder.Services.AddSingleton<AssemblyAnalysisService>();

// Downloads and decompiled sources left by a crash: every project's scratch directory goes
S3StorageService.RemoveScratch();

var app = builder.Build();

// Storage settings (S3_AUTH, the keys or the pod's web identity) fail now, at startup, not at the first request
app.Services.GetRequiredService<S3StorageService>();

// Configure the HTTP request pipeline
app.UseRouting();
app.UseCloudEvents();
app.MapControllers();
app.MapSubscribeHandler();

// Add health check endpoint
app.MapGet("/health", () => Results.Ok(new { status = "healthy", timestamp = DateTime.UtcNow }));

app.Run();
