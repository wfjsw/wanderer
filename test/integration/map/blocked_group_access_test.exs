defmodule WandererApp.Map.BlockedGroupAccessTest do
  @moduledoc """
  Integration coverage for WinterCo SEAT groups on access lists:

  1. A `:blocked` group member hides the map from a member of that group
     (`Maps.get_available_maps/1`, FilterMapsByRoles + filter_blocked_maps).
  2. A non-blocked group member keeps the map listed.
  3. A group member's character is listed for the map
     (`Maps.load_characters/2`, get_map_characters group expansion).
  """

  use WandererApp.DataCase, async: false

  alias WandererAppWeb.Factory

  test "a blocked group member hides the map from a member of that group" do
    %{map: map, user: user} = setup_group_access(:blocked)

    assert {:ok, maps} = WandererApp.Maps.get_available_maps(user)

    refute map.id in Enum.map(maps, & &1.id)
  end

  test "a group viewer keeps the map visible" do
    %{map: map, user: user} = setup_group_access(:viewer)

    assert {:ok, maps} = WandererApp.Maps.get_available_maps(user)

    assert map.id in Enum.map(maps, & &1.id)
  end

  test "a group member's character is listed for the map" do
    %{map: map, user: user, character: character} = setup_group_access(:viewer)

    assert {:ok, %{characters: characters}} = WandererApp.Maps.load_characters(map, user.id)

    assert character.id in Enum.map(characters, & &1.id)
  end

  defp setup_group_access(role) do
    owner_user = Factory.create_user()
    owner = Factory.create_character(%{user_id: owner_user.id})

    map =
      Factory.create_map(%{
        owner_id: owner.id,
        name: "Group ACL #{role}",
        slug: "group-acl-#{role}-#{System.unique_integer([:positive])}"
      })

    acl = Factory.create_access_list(owner.id, %{name: "Group #{role}"})
    Factory.create_map_access_list(map.id, acl.id)

    Factory.create_access_list_member(acl.id, %{
      eve_character_id: nil,
      winterco_group: "WiNG",
      name: "WiNG",
      role: to_string(role)
    })

    user = Factory.create_user()
    character = Factory.create_character(%{user_id: user.id})
    {:ok, character} = WandererApp.Api.Character.update(character, %{winterco_groups: ["WiNG"]})

    {:ok, user} = WandererApp.Api.User.by_id(user.id, load: :characters)

    %{map: map, user: user, character: character}
  end
end
