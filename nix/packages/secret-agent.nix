{ self, pkgs, ... }:
pkgs.buildGoModule {
  pname = "secret-agent";
  version = "0.1";
  src = "${self}";
  vendorHash = "sha256-xhqNVZFfZarnAUklGd9th8lEYA61wzYiiYkZZhJ1svY=";
  env.CGO_ENABLED = 1;
  flags = [
    "-trimpath"
    "-tags=linux"
  ];
  ldflags = [
    "-s"
    "-w"
  ];
}
