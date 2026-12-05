defmodule WandererApp.Ueberauth.Strategy.WinterCo.OAuthGroupsTest do
  use ExUnit.Case, async: true

  alias WandererApp.Ueberauth.Strategy.WinterCo.OAuth

  test "an explicit list is authoritative, including an empty one" do
    assert {:ok, ["WiNG"]} = OAuth.groups_from_claims(%{"groups" => ["WiNG"]})
    assert {:ok, []} = OAuth.groups_from_claims(%{"groups" => []})
  end

  test "a missing or malformed claim is not authoritative" do
    assert {:error, :no_groups_claim} = OAuth.groups_from_claims(%{})
    assert {:error, :no_groups_claim} = OAuth.groups_from_claims(%{"groups" => "WiNG"})
  end

  test "map-shaped groups normalise to names" do
    assert {:ok, ["WiNG", "Other"]} =
             OAuth.groups_from_claims(%{"groups" => [%{"name" => "WiNG"}, %{name: "Other"}]})
  end
end
